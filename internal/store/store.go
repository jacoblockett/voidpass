package store

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jacoblockett/voidpass/internal/crypto"
	"github.com/jacoblockett/voidpass/internal/normalize"
	"github.com/jacoblockett/voidpass/internal/ruleset"
)

const (
	Magic               = "VPDB"
	SchemaVersion       = uint16(1)
	HeaderSize          = 32
	RulesetNameMaxBytes = 64
	RowSize             = crypto.LookupIDSize + crypto.RotSaltSize + 8 + RulesetNameMaxBytes + crypto.NonceSize + crypto.EnvelopeCiphertextSize // 1184 bytes
	DefaultInitialChaff = 500

	FlagRulesetsOnly uint8 = 1 << 0
)

var (
	ErrDifferentGlobalSalt = errors.New("cannot blind-merge stores initialized with different global salts; bootstrap secondary devices with `vp import` or export with `--rulesets-only`")
	ErrCorruptStore        = errors.New("corrupt or unsupported voidpass store file")
)

// Header is the plaintext file header prepended to every store and export.
type Header struct {
	Version    uint16
	GlobalSalt [crypto.SaltSize]byte
	Argon2     crypto.Argon2Params
	Flags      uint8
}

// Row is a uniform fixed-size 1,184-byte record (real site or chaff).
type Row struct {
	LookupID  [crypto.LookupIDSize]byte
	RotSalt   [crypto.RotSaltSize]byte
	RotatedAt int64
	Ruleset   string
	Nonce     [crypto.NonceSize]byte
	Envelope  [crypto.EnvelopeCiphertextSize]byte
}

// Store holds an in-memory VoidPass store backed by a self-contained flat binary.
type Store struct {
	Header   Header
	Rulesets map[string]ruleset.Ruleset
	Rows     []Row
}

// DefaultPath resolves ~/.voidpass/store via os.UserHomeDir(), respecting
// VOIDPASS_STORE or VOIDPASS_HOME environment overrides.
func DefaultPath() (string, error) {
	if p := strings.TrimSpace(os.Getenv("VOIDPASS_STORE")); p != "" {
		return p, nil
	}
	if h := strings.TrimSpace(os.Getenv("VOIDPASS_HOME")); h != "" {
		return filepath.Join(h, "store"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".voidpass", "store"), nil
}

// New initializes a fresh Store with a random global_salt and initialChaff decoy rows.
func New(params crypto.Argon2Params, initialChaff int) (*Store, error) {
	var salt [crypto.SaltSize]byte
	if err := crypto.RandomBytes(salt[:]); err != nil {
		return nil, err
	}
	s := &Store{
		Header: Header{
			Version:    SchemaVersion,
			GlobalSalt: salt,
			Argon2:     params,
		},
		Rulesets: make(map[string]ruleset.Ruleset),
		Rows:     make([]Row, 0, initialChaff),
	}
	for range initialChaff {
		row, err := newChaffRow(s.plausibleRulesetNames())
		if err != nil {
			return nil, err
		}
		s.Rows = append(s.Rows, row)
	}
	return s, nil
}

// Load reads and parses a VPDB binary file from path.
func Load(path string) (*Store, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Decode(data)
}

// Save shuffles rows and atomically writes the store to path with 0600 permissions.
func (s *Store) Save(path string) error {
	if err := shuffleRows(s.Rows); err != nil {
		return err
	}
	data, err := s.Encode()
	if err != nil {
		return err
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create store directory: %w", err)
	}

	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("write temp store: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("commit store file: %w", err)
	}
	return nil
}

// Encode serializes the store into the self-contained VPDB binary format.
func (s *Store) Encode() ([]byte, error) {
	if s.Rulesets == nil {
		s.Rulesets = make(map[string]ruleset.Ruleset)
	}
	rsJSON, err := json.Marshal(s.Rulesets)
	if err != nil {
		return nil, fmt.Errorf("marshal rulesets: %w", err)
	}

	totalSize := HeaderSize + 4 + len(rsJSON) + 4 + len(s.Rows)*RowSize
	buf := bytes.NewBuffer(make([]byte, 0, totalSize))

	// Header (32 bytes)
	buf.WriteString(Magic)
	_ = binary.Write(buf, binary.BigEndian, s.Header.Version)
	buf.Write(s.Header.GlobalSalt[:])
	_ = binary.Write(buf, binary.BigEndian, s.Header.Argon2.Memory)
	_ = binary.Write(buf, binary.BigEndian, s.Header.Argon2.Iterations)
	buf.WriteByte(s.Header.Argon2.Threads)
	buf.WriteByte(s.Header.Flags)

	// Rulesets
	_ = binary.Write(buf, binary.BigEndian, uint32(len(rsJSON)))
	buf.Write(rsJSON)

	// Fixed-size rows
	_ = binary.Write(buf, binary.BigEndian, uint32(len(s.Rows)))
	var nameBuf [RulesetNameMaxBytes]byte
	for i := range s.Rows {
		row := &s.Rows[i]
		if len(row.Ruleset) > RulesetNameMaxBytes {
			return nil, fmt.Errorf("ruleset name %q exceeds %d bytes", row.Ruleset, RulesetNameMaxBytes)
		}
		buf.Write(row.LookupID[:])
		buf.Write(row.RotSalt[:])
		_ = binary.Write(buf, binary.BigEndian, uint64(row.RotatedAt))
		clear(nameBuf[:])
		copy(nameBuf[:], row.Ruleset)
		buf.Write(nameBuf[:])
		buf.Write(row.Nonce[:])
		buf.Write(row.Envelope[:])
	}

	return buf.Bytes(), nil
}

// Decode parses a VPDB binary payload into a Store.
func Decode(data []byte) (*Store, error) {
	if len(data) < HeaderSize+8 {
		return nil, ErrCorruptStore
	}
	if string(data[:4]) != Magic {
		return nil, ErrCorruptStore
	}

	ver := binary.BigEndian.Uint16(data[4:6])
	if ver != SchemaVersion {
		return nil, fmt.Errorf("%w: unsupported version %d", ErrCorruptStore, ver)
	}

	var hdr Header
	hdr.Version = ver
	copy(hdr.GlobalSalt[:], data[6:22])
	hdr.Argon2.Memory = binary.BigEndian.Uint32(data[22:26])
	hdr.Argon2.Iterations = binary.BigEndian.Uint32(data[26:30])
	hdr.Argon2.Threads = data[30]
	hdr.Flags = data[31]

	off := HeaderSize
	rsLen := int(binary.BigEndian.Uint32(data[off : off+4]))
	off += 4
	if off+rsLen+4 > len(data) {
		return nil, ErrCorruptStore
	}

	rulesets := make(map[string]ruleset.Ruleset)
	if rsLen > 0 {
		if err := json.Unmarshal(data[off:off+rsLen], &rulesets); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrCorruptStore, err)
		}
	}
	off += rsLen

	rowCount := int(binary.BigEndian.Uint32(data[off : off+4]))
	off += 4
	if off+rowCount*RowSize != len(data) {
		return nil, ErrCorruptStore
	}

	rows := make([]Row, rowCount)
	for i := range rowCount {
		var row Row
		copy(row.LookupID[:], data[off:off+32])
		off += 32
		copy(row.RotSalt[:], data[off:off+16])
		off += 16
		row.RotatedAt = int64(binary.BigEndian.Uint64(data[off : off+8]))
		off += 8
		row.Ruleset = string(bytes.TrimRight(data[off:off+RulesetNameMaxBytes], "\x00"))
		off += RulesetNameMaxBytes
		copy(row.Nonce[:], data[off:off+24])
		off += 24
		copy(row.Envelope[:], data[off:off+crypto.EnvelopeCiphertextSize])
		off += crypto.EnvelopeCiphertextSize
		rows[i] = row
	}

	return &Store{
		Header:   hdr,
		Rulesets: rulesets,
		Rows:     rows,
	}, nil
}

// FindRow returns the index and pointer to the row with lookupID, if present.
func (s *Store) FindRow(lookupID [crypto.LookupIDSize]byte) (int, *Row, bool) {
	for i := range s.Rows {
		if s.Rows[i].LookupID == lookupID {
			return i, &s.Rows[i], true
		}
	}
	return -1, nil, false
}

// assemblePayload follows any encrypted NextID continuation links starting from
// firstFrame, reassembles the byte stream, and decodes the EnvelopePayload.
func (s *Store) assemblePayload(keys *crypto.StoreKeys, primaryID [crypto.LookupIDSize]byte, firstFrame crypto.EnvelopeFrame) (crypto.EnvelopePayload, error) {
	if !firstFrame.HasNext {
		return crypto.DecodePayloadStream(firstFrame.Data, firstFrame.Compressed)
	}

	stream := make([]byte, 0, len(firstFrame.Data)*2)
	stream = append(stream, firstFrame.Data...)

	visited := map[[crypto.LookupIDSize]byte]bool{primaryID: true}
	nextID := firstFrame.NextID
	for {
		if visited[nextID] {
			return crypto.EnvelopePayload{}, fmt.Errorf("corrupt continuation chain cycle")
		}
		visited[nextID] = true

		_, nextRow, ok := s.FindRow(nextID)
		if !ok {
			return crypto.EnvelopePayload{}, fmt.Errorf("missing continuation chunk in store")
		}
		f, err := crypto.OpenEnvelopeFrame(nextRow.Envelope, keys.RowKey(nextID), nextRow.Nonce, nextID)
		if err != nil {
			return crypto.EnvelopePayload{}, err
		}
		if !f.IsContinuation {
			return crypto.EnvelopePayload{}, fmt.Errorf("corrupt continuation chunk flag")
		}
		stream = append(stream, f.Data...)
		if !f.HasNext {
			break
		}
		nextID = f.NextID
	}

	return crypto.DecodePayloadStream(stream, firstFrame.Compressed)
}

// collectContinuationIDs returns the lookup IDs of all continuation chunks
// linked after primaryID (excluding primaryID itself).
func (s *Store) collectContinuationIDs(keys *crypto.StoreKeys, primaryID [crypto.LookupIDSize]byte) [][crypto.LookupIDSize]byte {
	if keys == nil {
		return nil
	}
	_, row, ok := s.FindRow(primaryID)
	if !ok {
		return nil
	}
	frame, err := crypto.OpenEnvelopeFrame(row.Envelope, keys.RowKey(primaryID), row.Nonce, primaryID)
	if err != nil || !frame.HasNext {
		return nil
	}

	var ids [][crypto.LookupIDSize]byte
	visited := map[[crypto.LookupIDSize]byte]bool{primaryID: true}
	nextID := frame.NextID
	for {
		if visited[nextID] {
			break
		}
		visited[nextID] = true
		ids = append(ids, nextID)

		_, nextRow, ok := s.FindRow(nextID)
		if !ok {
			break
		}
		f, err := crypto.OpenEnvelopeFrame(nextRow.Envelope, keys.RowKey(nextID), nextRow.Nonce, nextID)
		if err != nil || !f.HasNext {
			break
		}
		nextID = f.NextID
	}
	return ids
}

func (s *Store) chaffContinuationChain(keys *crypto.StoreKeys, primaryID [crypto.LookupIDSize]byte) error {
	contIDs := s.collectContinuationIDs(keys, primaryID)
	if len(contIDs) == 0 {
		return nil
	}
	names := s.plausibleRulesetNames()
	for _, cid := range contIDs {
		if idx, _, ok := s.FindRow(cid); ok {
			chaff, err := newChaffRow(names)
			if err != nil {
				return err
			}
			s.Rows[idx] = chaff
		}
	}
	return nil
}

// ReadSite finds and decrypts the site row (and any continuation chunks) for lookupID.
// Returns found=false if absent.
func (s *Store) ReadSite(keys *crypto.StoreKeys, lookupID [crypto.LookupIDSize]byte) (*Row, crypto.EnvelopePayload, bool, error) {
	_, row, ok := s.FindRow(lookupID)
	if !ok {
		return nil, crypto.EnvelopePayload{}, false, nil
	}
	frame, err := crypto.OpenEnvelopeFrame(row.Envelope, keys.RowKey(lookupID), row.Nonce, lookupID)
	if err != nil {
		return nil, crypto.EnvelopePayload{}, true, err
	}
	if frame.IsContinuation {
		return nil, crypto.EnvelopePayload{}, false, nil
	}
	payload, err := s.assemblePayload(keys, lookupID, frame)
	if err != nil {
		return nil, crypto.EnvelopePayload{}, true, err
	}
	return row, payload, true, nil
}

// SiteMatch pairs a stored row with its decrypted envelope payload.
type SiteMatch struct {
	Row     Row
	Payload crypto.EnvelopePayload
}

// FindSitesByAddress scans authenticated real primary envelopes in memory and
// returns all stored profiles belonging to normalizedAddress using its one-way
// SiteTag (plus any legacy default row matching LookupID(normalizedAddress)).
func (s *Store) FindSitesByAddress(keys *crypto.StoreKeys, normalizedAddress string) []SiteMatch {
	if keys == nil || len(s.Rows) == 0 {
		return nil
	}
	wantTag := keys.SiteTag(normalizedAddress)
	defaultLID := keys.LookupID(normalizedAddress)

	var matches []SiteMatch
	for i := range s.Rows {
		row := s.Rows[i]
		frame, err := crypto.OpenEnvelopeFrame(row.Envelope, keys.RowKey(row.LookupID), row.Nonce, row.LookupID)
		if err != nil || frame.IsContinuation {
			continue
		}
		payload, err := s.assemblePayload(keys, row.LookupID, frame)
		if err != nil {
			continue
		}
		if payload.SiteTag == wantTag || (payload.SiteTag == "" && row.LookupID == defaultLID) {
			matches = append(matches, SiteMatch{Row: row, Payload: payload})
		}
	}

	sort.Slice(matches, func(i, j int) bool {
		li := normalize.ProfileLabel(matches[i].Payload.Name, matches[i].Payload.Username, matches[i].Payload.Email)
		lj := normalize.ProfileLabel(matches[j].Payload.Name, matches[j].Payload.Username, matches[j].Payload.Email)
		return li < lj
	})
	return matches
}

// ReplaceSiteKey atomically replaces an existing site's old lookup_id row (and
// any linked continuation chunks) with fresh chaff and writes the updated site
// at newLookupID.
func (s *Store) ReplaceSiteKey(keys *crypto.StoreKeys, oldLookupID, newLookupID [crypto.LookupIDSize]byte, rotSalt [crypto.RotSaltSize]byte, rotatedAt int64, rulesetName string, payload crypto.EnvelopePayload) error {
	if oldLookupID != newLookupID {
		if err := s.chaffContinuationChain(keys, oldLookupID); err != nil {
			return err
		}
		if idx, _, ok := s.FindRow(oldLookupID); ok {
			chaff, err := newChaffRow(s.plausibleRulesetNames())
			if err != nil {
				return err
			}
			s.Rows[idx] = chaff
		}
	}
	return s.UpsertSite(keys, newLookupID, rotSalt, rotatedAt, rulesetName, payload)
}

// UpsertSite compresses and encrypts payload into one or more uniform 1,184-byte
// rows (chaining continuation chunks when needed), chaffs any stale continuation
// rows, and mutates 5-10% of verified chaff rows.
func (s *Store) UpsertSite(keys *crypto.StoreKeys, lookupID [crypto.LookupIDSize]byte, rotSalt [crypto.RotSaltSize]byte, rotatedAt int64, rulesetName string, payload crypto.EnvelopePayload) error {
	if len(rulesetName) > RulesetNameMaxBytes {
		return fmt.Errorf("ruleset name %q exceeds %d bytes", rulesetName, RulesetNameMaxBytes)
	}

	if err := s.chaffContinuationChain(keys, lookupID); err != nil {
		return err
	}

	chunks, compressed, err := crypto.EncodePayloadChunks(payload)
	if err != nil {
		return err
	}

	chunkIDs := make([][crypto.LookupIDSize]byte, len(chunks))
	chunkIDs[0] = lookupID
	for i := 1; i < len(chunks); i++ {
		if err := crypto.RandomBytes(chunkIDs[i][:]); err != nil {
			return err
		}
	}

	for i, data := range chunks {
		var nonce [crypto.NonceSize]byte
		if err := crypto.RandomBytes(nonce[:]); err != nil {
			return err
		}
		frame := crypto.EnvelopeFrame{
			Compressed:     compressed,
			HasNext:        i+1 < len(chunks),
			IsContinuation: i > 0,
			Data:           data,
		}
		if frame.HasNext {
			frame.NextID = chunkIDs[i+1]
		}

		cid := chunkIDs[i]
		env, err := crypto.SealEnvelopeFrame(frame, keys.RowKey(cid), nonce, cid)
		if err != nil {
			return err
		}

		row := Row{
			LookupID:  cid,
			RotatedAt: rotatedAt,
			Nonce:     nonce,
			Envelope:  env,
		}
		if i == 0 {
			row.RotSalt = rotSalt
			row.Ruleset = rulesetName
		} else {
			if err := crypto.RandomBytes(row.RotSalt[:]); err != nil {
				return err
			}
		}

		if idx, _, ok := s.FindRow(cid); ok {
			s.Rows[idx] = row
		} else {
			s.Rows = append(s.Rows, row)
		}
	}

	return s.MutateChaff(keys)
}

// DeleteSite overwrites the matching row (and any linked continuation chunks)
// with fresh chaff and mutates 5-10% of other chaff rows.
func (s *Store) DeleteSite(keys *crypto.StoreKeys, lookupID [crypto.LookupIDSize]byte) (bool, error) {
	idx, _, ok := s.FindRow(lookupID)
	if !ok {
		return false, nil
	}
	if err := s.chaffContinuationChain(keys, lookupID); err != nil {
		return false, err
	}
	chaff, err := newChaffRow(s.plausibleRulesetNames())
	if err != nil {
		return false, err
	}
	s.Rows[idx] = chaff
	return true, s.MutateChaff(keys)
}

// CountRealRulesetRefs counts authenticated real site rows referencing ruleset name.
func (s *Store) CountRealRulesetRefs(keys *crypto.StoreKeys, name string) int {
	count := 0
	for i := range s.Rows {
		if s.Rows[i].Ruleset != name {
			continue
		}
		if isRealRow(keys, &s.Rows[i]) {
			count++
		}
	}
	return count
}

// ClearRealRulesetRefs resets all real sites referencing name back to the default
// ruleset ("") and refreshes any chaff decoys that carried name.
func (s *Store) ClearRealRulesetRefs(keys *crypto.StoreKeys, name string) (int, error) {
	cleared := 0
	plausible := s.plausibleRulesetNamesExcluding(name)
	for i := range s.Rows {
		if s.Rows[i].Ruleset != name {
			continue
		}
		if isRealRow(keys, &s.Rows[i]) {
			s.Rows[i].Ruleset = ""
			cleared++
		} else {
			pick, err := pickName(plausible)
			if err != nil {
				return cleared, err
			}
			s.Rows[i].Ruleset = pick
		}
	}
	return cleared, nil
}

// MutateChaff refreshes rotated_at, nonce, and envelope on 5-10% of verified
// chaff rows so snapshots over time cannot isolate real account mutations.
func (s *Store) MutateChaff(keys *crypto.StoreKeys) error {
	if keys == nil || len(s.Rows) == 0 {
		return nil
	}
	chaffIdx := make([]int, 0, len(s.Rows))
	for i := range s.Rows {
		if !isRealRow(keys, &s.Rows[i]) {
			chaffIdx = append(chaffIdx, i)
		}
	}
	if len(chaffIdx) == 0 {
		return nil
	}

	// Pick 5-10% of chaff rows (at least 1 when chaff exists).
	pct := 5 + randInt(6) // 5..10
	n := (len(chaffIdx) * pct) / 100
	if n < 1 {
		n = 1
	}

	if err := shuffleInts(chaffIdx); err != nil {
		return err
	}
	now := time.Now().Unix()
	for _, idx := range chaffIdx[:n] {
		// Jitter timestamp within the last 30 days.
		jitter := int64(randInt(30 * 24 * 3600))
		s.Rows[idx].RotatedAt = now - jitter
		if err := crypto.RandomBytes(s.Rows[idx].Nonce[:]); err != nil {
			return err
		}
		if err := crypto.RandomBytes(s.Rows[idx].Envelope[:]); err != nil {
			return err
		}
	}
	return nil
}

// ExportFull clones the store, mutates 5-10% chaff when unlocked, shuffles, and encodes.
func (s *Store) ExportFull(keys *crypto.StoreKeys) ([]byte, error) {
	clone := s.clone()
	if keys != nil {
		if err := clone.MutateChaff(keys); err != nil {
			return nil, err
		}
	}
	if err := shuffleRows(clone.Rows); err != nil {
		return nil, err
	}
	return clone.Encode()
}

// ExportSelective exports only rows matching lookupIDs (including any linked
// continuation chunks and referenced rulesets), padded with newly generated
// chaff rows to obscure account count.
func (s *Store) ExportSelective(keys *crypto.StoreKeys, lookupIDs [][crypto.LookupIDSize]byte, minChaff int) ([]byte, int, error) {
	wanted := make(map[[crypto.LookupIDSize]byte]bool, len(lookupIDs))
	primaryWanted := make(map[[crypto.LookupIDSize]byte]bool, len(lookupIDs))
	for _, id := range lookupIDs {
		wanted[id] = true
		primaryWanted[id] = true
		for _, cid := range s.collectContinuationIDs(keys, id) {
			wanted[cid] = true
		}
	}

	exp := &Store{
		Header:   s.Header,
		Rulesets: make(map[string]ruleset.Ruleset),
		Rows:     make([]Row, 0, len(wanted)+minChaff),
	}
	exp.Header.Flags &^= FlagRulesetsOnly

	found := 0
	for i := range s.Rows {
		if wanted[s.Rows[i].LookupID] {
			exp.Rows = append(exp.Rows, s.Rows[i])
			if primaryWanted[s.Rows[i].LookupID] {
				found++
			}
			if rn := s.Rows[i].Ruleset; rn != "" {
				if r, ok := s.Rulesets[rn]; ok {
					exp.Rulesets[rn] = r
				}
			}
		}
	}

	chaffCount := max(minChaff, found*10)
	names := exp.plausibleRulesetNames()
	for range chaffCount {
		c, err := newChaffRow(names)
		if err != nil {
			return nil, found, err
		}
		exp.Rows = append(exp.Rows, c)
	}

	if err := shuffleRows(exp.Rows); err != nil {
		return nil, found, err
	}
	data, err := exp.Encode()
	return data, found, err
}

// ExportRulesetsOnly encodes only named ruleset profiles with zero site rows.
func (s *Store) ExportRulesetsOnly() ([]byte, error) {
	exp := &Store{
		Header:   s.Header,
		Rulesets: make(map[string]ruleset.Ruleset, len(s.Rulesets)),
		Rows:     nil,
	}
	exp.Header.Flags |= FlagRulesetsOnly
	for k, v := range s.Rulesets {
		exp.Rulesets[k] = v
	}
	return exp.Encode()
}

// ImportResult summarizes a blind merge operation.
type ImportResult struct {
	RowsAdded        int
	RowsUpdated      int
	RowsKeptLocal    int
	RulesetsAdded    int
	RulesetsUpdated  int
	RulesetsSkipped  int
}

// Import merges incoming into s. When s is freshly initialized (adoptHeader=true),
// s adopts incoming's header/global_salt so future blind syncs match.
// onRulesetConflict is called when a named ruleset differs and overwrite is false;
// returning true overwrites local with incoming.
func (s *Store) Import(incoming *Store, adoptHeader bool, overwrite bool, onRulesetConflict func(name string, local, inc ruleset.Ruleset) (bool, error)) (ImportResult, error) {
	var res ImportResult

	rulesetsOnly := (incoming.Header.Flags & FlagRulesetsOnly) != 0
	if !rulesetsOnly {
		if adoptHeader {
			s.Header = incoming.Header
			s.Header.Flags &^= FlagRulesetsOnly
		} else if s.Header.GlobalSalt != incoming.Header.GlobalSalt {
			return res, ErrDifferentGlobalSalt
		}
	}

	if s.Rulesets == nil {
		s.Rulesets = make(map[string]ruleset.Ruleset)
	}
	for name, incRule := range incoming.Rulesets {
		localRule, exists := s.Rulesets[name]
		if !exists {
			s.Rulesets[name] = incRule
			res.RulesetsAdded++
			continue
		}
		if localRule.CanonicalString() == incRule.CanonicalString() {
			continue
		}
		takeIncoming := overwrite
		if !takeIncoming && onRulesetConflict != nil {
			var err error
			takeIncoming, err = onRulesetConflict(name, localRule, incRule)
			if err != nil {
				return res, err
			}
		}
		if takeIncoming {
			s.Rulesets[name] = incRule
			res.RulesetsUpdated++
		} else {
			res.RulesetsSkipped++
		}
	}

	if rulesetsOnly {
		return res, nil
	}

	index := make(map[[crypto.LookupIDSize]byte]int, len(s.Rows))
	for i := range s.Rows {
		index[s.Rows[i].LookupID] = i
	}

	for _, incRow := range incoming.Rows {
		if idx, exists := index[incRow.LookupID]; exists {
			if overwrite || incRow.RotatedAt > s.Rows[idx].RotatedAt {
				s.Rows[idx] = incRow
				res.RowsUpdated++
			} else {
				res.RowsKeptLocal++
			}
		} else {
			index[incRow.LookupID] = len(s.Rows)
			s.Rows = append(s.Rows, incRow)
			res.RowsAdded++
		}
	}

	return res, nil
}

func (s *Store) clone() *Store {
	c := &Store{
		Header:   s.Header,
		Rulesets: make(map[string]ruleset.Ruleset, len(s.Rulesets)),
		Rows:     slices.Clone(s.Rows),
	}
	for k, v := range s.Rulesets {
		c.Rulesets[k] = v
	}
	return c
}

func (s *Store) plausibleRulesetNames() []string {
	return s.plausibleRulesetNamesExcluding("")
}

func (s *Store) plausibleRulesetNamesExcluding(exclude string) []string {
	// Weight "" (default ruleset) heavily alongside any existing named rulesets.
	names := []string{"", "", "", ""}
	for k := range s.Rulesets {
		if k != "" && k != exclude {
			names = append(names, k)
		}
	}
	return names
}

func isRealRow(keys *crypto.StoreKeys, row *Row) bool {
	if keys == nil {
		return false
	}
	rowKey := keys.RowKey(row.LookupID)
	_, err := crypto.OpenEnvelopeFrame(row.Envelope, rowKey, row.Nonce, row.LookupID)
	return err == nil
}

func newChaffRow(plausibleNames []string) (Row, error) {
	var r Row
	if err := crypto.RandomBytes(r.LookupID[:]); err != nil {
		return r, err
	}
	if err := crypto.RandomBytes(r.RotSalt[:]); err != nil {
		return r, err
	}
	if err := crypto.RandomBytes(r.Nonce[:]); err != nil {
		return r, err
	}
	if err := crypto.RandomBytes(r.Envelope[:]); err != nil {
		return r, err
	}
	// Jitter rotated_at over the past 2 years.
	r.RotatedAt = time.Now().Unix() - int64(randInt(730*24*3600))
	name, err := pickName(plausibleNames)
	if err != nil {
		return r, err
	}
	r.Ruleset = name
	return r, nil
}

func pickName(names []string) (string, error) {
	if len(names) == 0 {
		return "", nil
	}
	return names[randInt(len(names))], nil
}

func randInt(n int) int {
	if n <= 1 {
		return 0
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0
	}
	return int(v.Int64())
}

func shuffleRows(rows []Row) error {
	for i := len(rows) - 1; i > 0; i-- {
		j := randInt(i + 1)
		rows[i], rows[j] = rows[j], rows[i]
	}
	return nil
}

func shuffleInts(s []int) error {
	for i := len(s) - 1; i > 0; i-- {
		j := randInt(i + 1)
		s[i], s[j] = s[j], s[i]
	}
	return nil
}
