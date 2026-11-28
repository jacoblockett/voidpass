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
	"sync"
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
	SaltEntrySize       = crypto.SaltSize + 4 + 4 + 1                                                                                        // 25 bytes
	DefaultInitialChaff = 500

	FlagRulesetsOnly  uint8 = 1 << 0
	FlagHasExtraSalts uint8 = 1 << 1
)

var (
	ErrCorruptStore = errors.New("corrupt or unsupported voidpass store file")
)

// SaltEntry holds a store's global_salt and its Argon2id parameters.
type SaltEntry struct {
	GlobalSalt [crypto.SaltSize]byte
	Argon2     crypto.Argon2Params
}

// Keyring holds derived StoreKeys for a store's primary salt and any merged
// ExtraSalts. Primary is always All[0] when non-empty.
type Keyring struct {
	Primary *crypto.StoreKeys
	All     []*crypto.StoreKeys
}

// SingleKeyring wraps a single StoreKeys into a Keyring.
func SingleKeyring(keys *crypto.StoreKeys) *Keyring {
	if keys == nil {
		return nil
	}
	return &Keyring{
		Primary: keys,
		All:     []*crypto.StoreKeys{keys},
	}
}

// Header is the plaintext file header prepended to every store and export.
type Header struct {
	Version    uint16
	GlobalSalt [crypto.SaltSize]byte
	Argon2     crypto.Argon2Params
	Flags      uint8
}

// Row is a uniform fixed-size 1,184-byte record (real profile or chaff).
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
	Header     Header
	ExtraSalts []SaltEntry
	Rulesets   map[string]ruleset.Ruleset
	Rows       []Row
}

// DeriveKeyring derives StoreKeys for the primary salt and any ExtraSalts
// (in parallel when multiple salts are present).
func (s *Store) DeriveKeyring(masterPassword string) (*Keyring, error) {
	entries := make([]SaltEntry, 0, 1+len(s.ExtraSalts))
	entries = append(entries, SaltEntry{
		GlobalSalt: s.Header.GlobalSalt,
		Argon2:     s.Header.Argon2,
	})
	entries = append(entries, s.ExtraSalts...)

	if len(entries) == 1 {
		k, err := crypto.DeriveStoreKeys(masterPassword, entries[0].GlobalSalt[:], entries[0].Argon2)
		if err != nil {
			return nil, err
		}
		return SingleKeyring(k), nil
	}

	all := make([]*crypto.StoreKeys, len(entries))
	errs := make([]error, len(entries))
	var wg sync.WaitGroup
	for i, e := range entries {
		wg.Add(1)
		go func(idx int, ent SaltEntry) {
			defer wg.Done()
			all[idx], errs[idx] = crypto.DeriveStoreKeys(masterPassword, ent.GlobalSalt[:], ent.Argon2)
		}(i, e)
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return nil, err
		}
	}
	return &Keyring{
		Primary: all[0],
		All:     all,
	}, nil
}

func (s *Store) addExtraSalt(entry SaltEntry) {
	if entry.GlobalSalt == s.Header.GlobalSalt {
		return
	}
	for _, existing := range s.ExtraSalts {
		if existing.GlobalSalt == entry.GlobalSalt {
			return
		}
	}
	s.ExtraSalts = append(s.ExtraSalts, entry)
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

	flags := s.Header.Flags
	if len(s.ExtraSalts) > 0 {
		flags |= FlagHasExtraSalts
	} else {
		flags &^= FlagHasExtraSalts
	}

	extraBytes := 0
	if len(s.ExtraSalts) > 0 {
		extraBytes = 2 + len(s.ExtraSalts)*SaltEntrySize
	}
	totalSize := HeaderSize + 4 + len(rsJSON) + 4 + len(s.Rows)*RowSize + extraBytes
	buf := bytes.NewBuffer(make([]byte, 0, totalSize))

	// Header (32 bytes)
	buf.WriteString(Magic)
	_ = binary.Write(buf, binary.BigEndian, s.Header.Version)
	buf.Write(s.Header.GlobalSalt[:])
	_ = binary.Write(buf, binary.BigEndian, s.Header.Argon2.Memory)
	_ = binary.Write(buf, binary.BigEndian, s.Header.Argon2.Iterations)
	buf.WriteByte(s.Header.Argon2.Threads)
	buf.WriteByte(flags)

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

	// Optional merged extra salts trailer (only written when FlagHasExtraSalts is set)
	if len(s.ExtraSalts) > 0 {
		_ = binary.Write(buf, binary.BigEndian, uint16(len(s.ExtraSalts)))
		for _, es := range s.ExtraSalts {
			buf.Write(es.GlobalSalt[:])
			_ = binary.Write(buf, binary.BigEndian, es.Argon2.Memory)
			_ = binary.Write(buf, binary.BigEndian, es.Argon2.Iterations)
			buf.WriteByte(es.Argon2.Threads)
		}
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
	if rowCount < 0 || off+rowCount*RowSize > len(data) {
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

	var extraSalts []SaltEntry
	if (hdr.Flags & FlagHasExtraSalts) != 0 {
		if off+2 > len(data) {
			return nil, ErrCorruptStore
		}
		extraCount := int(binary.BigEndian.Uint16(data[off : off+2]))
		off += 2
		if off+extraCount*SaltEntrySize != len(data) {
			return nil, ErrCorruptStore
		}
		stTmp := &Store{Header: hdr}
		for range extraCount {
			var es SaltEntry
			copy(es.GlobalSalt[:], data[off:off+crypto.SaltSize])
			off += crypto.SaltSize
			es.Argon2.Memory = binary.BigEndian.Uint32(data[off : off+4])
			off += 4
			es.Argon2.Iterations = binary.BigEndian.Uint32(data[off : off+4])
			off += 4
			es.Argon2.Threads = data[off]
			off++
			stTmp.addExtraSalt(es)
		}
		extraSalts = stTmp.ExtraSalts
	} else if off != len(data) {
		return nil, ErrCorruptStore
	}

	return &Store{
		Header:     hdr,
		ExtraSalts: extraSalts,
		Rulesets:   rulesets,
		Rows:       rows,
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
func (s *Store) collectContinuationIDs(kr *Keyring, primaryID [crypto.LookupIDSize]byte) [][crypto.LookupIDSize]byte {
	if kr == nil || len(kr.All) == 0 {
		return nil
	}
	_, row, ok := s.FindRow(primaryID)
	if !ok {
		return nil
	}
	keys, frame, ok := openRowWithKeyring(kr, row)
	if !ok || !frame.HasNext {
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

func (s *Store) chaffContinuationChain(kr *Keyring, primaryID [crypto.LookupIDSize]byte) error {
	contIDs := s.collectContinuationIDs(kr, primaryID)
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

// HasRowForKey returns true if any salt in kr already has a row stored for rawKey.
func (s *Store) HasRowForKey(kr *Keyring, rawKey string) bool {
	if kr == nil {
		return false
	}
	for _, k := range kr.All {
		if _, _, ok := s.FindRow(k.LookupID(rawKey)); ok {
			return true
		}
	}
	return false
}

// ReadProfile finds and decrypts the profile row (and any continuation chunks) for lookupID.
// Returns found=false if absent.
func (s *Store) ReadProfile(kr *Keyring, lookupID [crypto.LookupIDSize]byte) (*Row, crypto.EnvelopePayload, bool, error) {
	_, row, ok := s.FindRow(lookupID)
	if !ok {
		return nil, crypto.EnvelopePayload{}, false, nil
	}
	if kr == nil || len(kr.All) == 0 {
		return nil, crypto.EnvelopePayload{}, true, crypto.ErrEnvelopeAuth
	}
	var lastErr error
	for _, k := range kr.All {
		frame, err := crypto.OpenEnvelopeFrame(row.Envelope, k.RowKey(lookupID), row.Nonce, lookupID)
		if err != nil {
			lastErr = err
			continue
		}
		if frame.IsContinuation {
			return nil, crypto.EnvelopePayload{}, false, nil
		}
		payload, err := s.assemblePayload(k, lookupID, frame)
		if err != nil {
			return nil, crypto.EnvelopePayload{}, true, err
		}
		return row, payload, true, nil
	}
	return nil, crypto.EnvelopePayload{}, true, lastErr
}

// ReadProfileByKey checks every salt in kr for a legacy O(1) lookup by rawKey,
// returning the newest authenticated match (if any).
func (s *Store) ReadProfileByKey(kr *Keyring, rawKey string) (*Row, crypto.EnvelopePayload, bool, error) {
	if kr == nil || len(kr.All) == 0 {
		return nil, crypto.EnvelopePayload{}, false, nil
	}
	var (
		bestRow     *Row
		bestPayload crypto.EnvelopePayload
		foundAny    bool
		firstErr    error
	)
	for _, k := range kr.All {
		lid := k.LookupID(rawKey)
		row, payload, found, err := s.ReadProfile(SingleKeyring(k), lid)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if !found {
			continue
		}
		if !foundAny || row.RotatedAt > bestRow.RotatedAt {
			r := *row
			bestRow = &r
			bestPayload = payload
			foundAny = true
		}
	}
	if foundAny {
		return bestRow, bestPayload, true, nil
	}
	if firstErr != nil {
		return nil, crypto.EnvelopePayload{}, true, firstErr
	}
	return nil, crypto.EnvelopePayload{}, false, nil
}

// ProfileMatch pairs a stored row with its decrypted envelope payload and any
// older duplicate LookupIDs for the exact same profile from other merged salts.
type ProfileMatch struct {
	Row          Row
	Payload      crypto.EnvelopePayload
	DuplicateIDs [][crypto.LookupIDSize]byte
}

// ListProfiles decrypts and returns all authenticated real primary profiles
// across all salts in kr, deduplicated by newest RotatedAt and sorted cleanly.
func (s *Store) ListProfiles(kr *Keyring) []ProfileMatch {
	return s.scanProfiles(kr, nil)
}

// FindProfiles scans authenticated real primary envelopes across all salts in
// kr and returns all stored profiles matching normalizedTarget by keyed
// ProfileTag, legacy LookupID, or encrypted profile Name. Overlapping identical
// profiles across merged salts are deduplicated by newest RotatedAt.
func (s *Store) FindProfiles(kr *Keyring, normalizedTarget string) []ProfileMatch {
	if kr == nil || len(kr.All) == 0 || len(s.Rows) == 0 {
		return nil
	}
	wantTags := make([]string, len(kr.All))
	defaultLIDs := make([][crypto.LookupIDSize]byte, len(kr.All))
	for i, k := range kr.All {
		wantTags[i] = k.ProfileTag(normalizedTarget)
		defaultLIDs[i] = k.LookupID(normalizedTarget)
	}
	return s.scanProfiles(kr, func(ki int, row Row, payload crypto.EnvelopePayload) (string, bool) {
		matchedTag := payload.SiteTag == wantTags[ki] || (payload.SiteTag == "" && row.LookupID == defaultLIDs[ki])
		matchedName := payload.Name != "" && normalize.CanonicalName(payload.Name) == normalizedTarget
		if !matchedTag && !matchedName {
			return "", false
		}
		if payload.Target != "" {
			return payload.Target, true
		}
		return normalizedTarget, true
	})
}

func (s *Store) scanProfiles(kr *Keyring, filter func(ki int, row Row, payload crypto.EnvelopePayload) (string, bool)) []ProfileMatch {
	if kr == nil || len(kr.All) == 0 || len(s.Rows) == 0 {
		return nil
	}

	type candidate struct {
		match    ProfileMatch
		keyOrder int
	}
	byProfile := make(map[string]*candidate)

	for i := range s.Rows {
		row := s.Rows[i]
		for ki, k := range kr.All {
			frame, err := crypto.OpenEnvelopeFrame(row.Envelope, k.RowKey(row.LookupID), row.Nonce, row.LookupID)
			if err != nil {
				continue
			}
			if frame.IsContinuation {
				break
			}
			payload, err := s.assemblePayload(k, row.LookupID, frame)
			if err != nil {
				break
			}
			canonTarget := payload.Target
			if filter != nil {
				var ok bool
				canonTarget, ok = filter(ki, row, payload)
				if !ok {
					break
				}
			}
			pkey := normalize.RowKey(canonTarget, payload.Name, payload.Username, payload.Email)
			if canonTarget == "" && payload.Name == "" && payload.Username == "" && payload.Email == "" {
				pkey = string(row.LookupID[:])
			}
			cur, exists := byProfile[pkey]
			if !exists {
				byProfile[pkey] = &candidate{
					match:    ProfileMatch{Row: row, Payload: payload},
					keyOrder: ki,
				}
			} else if row.RotatedAt > cur.match.Row.RotatedAt || (row.RotatedAt == cur.match.Row.RotatedAt && ki < cur.keyOrder) {
				dups := append(cur.match.DuplicateIDs, cur.match.Row.LookupID)
				cur.match = ProfileMatch{Row: row, Payload: payload, DuplicateIDs: dups}
				cur.keyOrder = ki
			} else {
				cur.match.DuplicateIDs = append(cur.match.DuplicateIDs, row.LookupID)
			}
			break
		}
	}

	matches := make([]ProfileMatch, 0, len(byProfile))
	for _, c := range byProfile {
		matches = append(matches, c.match)
	}

	sort.Slice(matches, func(i, j int) bool {
		if filter == nil && matches[i].Payload.Target != matches[j].Payload.Target {
			return matches[i].Payload.Target < matches[j].Payload.Target
		}
		li := normalize.ProfileLabel(matches[i].Payload.Name, matches[i].Payload.Username, matches[i].Payload.Email)
		lj := normalize.ProfileLabel(matches[j].Payload.Name, matches[j].Payload.Username, matches[j].Payload.Email)
		if li != lj {
			return li < lj
		}
		return matches[i].Payload.Target < matches[j].Payload.Target
	})
	return matches
}

// Rekey decrypts all real profiles under oldKR, preserves each derived password
// via deriveCurrentPW into SavedPassword when not already saved, generates a
// fresh global_salt and chaff pool, and re-encrypts every profile under
// newMasterPW. Returns the number of re-encrypted profiles.
func (s *Store) Rekey(oldKR *Keyring, newMasterPW string, initialChaff int, deriveCurrentPW func(row Row, payload crypto.EnvelopePayload) (string, error)) (int, error) {
	profiles := s.ListProfiles(oldKR)
	if len(profiles) == 0 {
		return 0, nil
	}

	chaffCount := initialChaff
	if chaffCount < 0 {
		chaffCount = 0
	}
	if existingChaff := len(s.Rows) - len(profiles); existingChaff > chaffCount {
		chaffCount = existingChaff
	}

	next, err := New(s.Header.Argon2, chaffCount)
	if err != nil {
		return 0, err
	}
	for name, r := range s.Rulesets {
		next.Rulesets[name] = r
	}

	newKR, err := next.DeriveKeyring(newMasterPW)
	if err != nil {
		return 0, err
	}

	for _, m := range profiles {
		payload := m.Payload
		if payload.SavedPassword == "" && deriveCurrentPW != nil {
			pw, err := deriveCurrentPW(m.Row, payload)
			if err != nil {
				return 0, err
			}
			payload.SavedPassword = pw
		}

		rowKey := normalize.RowKey(payload.Target, payload.Name, payload.Username, payload.Email)
		newLID := newKR.Primary.LookupID(rowKey)
		payload.SiteTag = newKR.Primary.ProfileTag(payload.Target)

		var rotSalt [crypto.RotSaltSize]byte
		if err := crypto.RandomBytes(rotSalt[:]); err != nil {
			return 0, err
		}
		if err := next.UpsertProfileDeferredChaff(newKR, newLID, rotSalt, m.Row.RotatedAt, m.Row.Ruleset, payload); err != nil {
			return 0, err
		}
	}

	if err := next.MutateChaff(newKR); err != nil {
		return 0, err
	}

	*s = *next
	return len(profiles), nil
}

// ReplaceProfileKey atomically replaces an existing profile's old lookup_id row
// (and any linked continuation chunks) with fresh chaff and writes the updated
// profile at newLookupID under kr.Primary.
func (s *Store) ReplaceProfileKey(kr *Keyring, oldLookupID, newLookupID [crypto.LookupIDSize]byte, rotSalt [crypto.RotSaltSize]byte, rotatedAt int64, rulesetName string, payload crypto.EnvelopePayload) error {
	if oldLookupID != newLookupID {
		if err := s.chaffRowAndChain(kr, oldLookupID); err != nil {
			return err
		}
	}
	return s.UpsertProfile(kr, newLookupID, rotSalt, rotatedAt, rulesetName, payload)
}

func (s *Store) chaffRowAndChain(kr *Keyring, lookupID [crypto.LookupIDSize]byte) error {
	if err := s.chaffContinuationChain(kr, lookupID); err != nil {
		return err
	}
	if idx, _, ok := s.FindRow(lookupID); ok {
		chaff, err := newChaffRow(s.plausibleRulesetNames())
		if err != nil {
			return err
		}
		s.Rows[idx] = chaff
	}
	return nil
}

// ChaffDuplicates overwrites any duplicate LookupIDs (and their continuation
// chains) from older merged salts with fresh chaff.
func (s *Store) ChaffDuplicates(kr *Keyring, dupIDs [][crypto.LookupIDSize]byte) error {
	for _, id := range dupIDs {
		if err := s.chaffRowAndChain(kr, id); err != nil {
			return err
		}
	}
	return nil
}

// UpsertProfileDeferredChaff writes a profile without mutating chaff rows,
// allowing bulk imports to call MutateChaff once at the end.
func (s *Store) UpsertProfileDeferredChaff(kr *Keyring, lookupID [crypto.LookupIDSize]byte, rotSalt [crypto.RotSaltSize]byte, rotatedAt int64, rulesetName string, payload crypto.EnvelopePayload) error {
	if kr == nil || kr.Primary == nil {
		return fmt.Errorf("store keyring not initialized")
	}
	if len(rulesetName) > RulesetNameMaxBytes {
		return fmt.Errorf("ruleset name %q exceeds %d bytes", rulesetName, RulesetNameMaxBytes)
	}

	if err := s.chaffContinuationChain(kr, lookupID); err != nil {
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
		env, err := crypto.SealEnvelopeFrame(frame, kr.Primary.RowKey(cid), nonce, cid)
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

	return nil
}

// UpsertProfile compresses and encrypts payload into one or more uniform 1,184-byte
// rows under kr.Primary (chaining continuation chunks when needed), chaffs any
// stale continuation rows, and mutates 5-10% of verified chaff rows.
func (s *Store) UpsertProfile(kr *Keyring, lookupID [crypto.LookupIDSize]byte, rotSalt [crypto.RotSaltSize]byte, rotatedAt int64, rulesetName string, payload crypto.EnvelopePayload) error {
	if err := s.UpsertProfileDeferredChaff(kr, lookupID, rotSalt, rotatedAt, rulesetName, payload); err != nil {
		return err
	}
	return s.MutateChaff(kr)
}

// DeleteProfile overwrites the matching row (and any linked continuation chunks)
// with fresh chaff and mutates 5-10% of other chaff rows.
func (s *Store) DeleteProfile(kr *Keyring, lookupID [crypto.LookupIDSize]byte) (bool, error) {
	idx, _, ok := s.FindRow(lookupID)
	if !ok {
		return false, nil
	}
	if err := s.chaffContinuationChain(kr, lookupID); err != nil {
		return false, err
	}
	chaff, err := newChaffRow(s.plausibleRulesetNames())
	if err != nil {
		return false, err
	}
	s.Rows[idx] = chaff
	return true, s.MutateChaff(kr)
}

// CountRealRulesetRefs counts authenticated real profile rows across all salts
// referencing ruleset name.
func (s *Store) CountRealRulesetRefs(kr *Keyring, name string) int {
	count := 0
	for i := range s.Rows {
		if s.Rows[i].Ruleset != name {
			continue
		}
		if isRealRow(kr, &s.Rows[i]) {
			count++
		}
	}
	return count
}

// ClearRealRulesetRefs resets all real profiles across all salts referencing name
// back to the default ruleset ("") and refreshes any chaff decoys carrying name.
func (s *Store) ClearRealRulesetRefs(kr *Keyring, name string) (int, error) {
	cleared := 0
	plausible := s.plausibleRulesetNamesExcluding(name)
	for i := range s.Rows {
		if s.Rows[i].Ruleset != name {
			continue
		}
		if isRealRow(kr, &s.Rows[i]) {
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
func (s *Store) MutateChaff(kr *Keyring) error {
	if kr == nil || len(kr.All) == 0 || len(s.Rows) == 0 {
		return nil
	}
	chaffIdx := make([]int, 0, len(s.Rows))
	for i := range s.Rows {
		if !isRealRow(kr, &s.Rows[i]) {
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
func (s *Store) ExportFull(kr *Keyring) ([]byte, error) {
	clone := s.clone()
	if kr != nil {
		if err := clone.MutateChaff(kr); err != nil {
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
func (s *Store) ExportSelective(kr *Keyring, lookupIDs [][crypto.LookupIDSize]byte, minChaff int) ([]byte, int, error) {
	wanted := make(map[[crypto.LookupIDSize]byte]bool, len(lookupIDs))
	primaryWanted := make(map[[crypto.LookupIDSize]byte]bool, len(lookupIDs))
	for _, id := range lookupIDs {
		wanted[id] = true
		primaryWanted[id] = true
		for _, cid := range s.collectContinuationIDs(kr, id) {
			wanted[cid] = true
		}
	}

	exp := &Store{
		Header:     s.Header,
		ExtraSalts: slices.Clone(s.ExtraSalts),
		Rulesets:   make(map[string]ruleset.Ruleset),
		Rows:       make([]Row, 0, len(wanted)+minChaff),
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

// ExportRulesetsOnly encodes only named ruleset profiles with zero profile rows.
func (s *Store) ExportRulesetsOnly() ([]byte, error) {
	exp := &Store{
		Header:   s.Header,
		Rulesets: make(map[string]ruleset.Ruleset, len(s.Rulesets)),
		Rows:     nil,
	}
	exp.Header.Flags |= FlagRulesetsOnly
	exp.Header.Flags &^= FlagHasExtraSalts
	for k, v := range s.Rulesets {
		exp.Rulesets[k] = v
	}
	return exp.Encode()
}

// ImportResult summarizes a blind merge operation.
type ImportResult struct {
	RowsAdded       int
	RowsUpdated     int
	RowsKeptLocal   int
	RulesetsAdded   int
	RulesetsUpdated int
	RulesetsSkipped int
}

// Import merges incoming into s. When s is freshly initialized (adoptHeader=true),
// s adopts incoming's header/global_salt and any ExtraSalts. When incoming has a
// different global_salt, s retains both salts via ExtraSalts so all rows remain
// accessible under their original master password without re-encryption.
// onRulesetConflict is called when a named ruleset differs and overwrite is false;
// returning true overwrites local with incoming.
func (s *Store) Import(incoming *Store, adoptHeader bool, overwrite bool, onRulesetConflict func(name string, local, inc ruleset.Ruleset) (bool, error)) (ImportResult, error) {
	var res ImportResult

	rulesetsOnly := (incoming.Header.Flags & FlagRulesetsOnly) != 0
	if !rulesetsOnly {
		if adoptHeader {
			s.Header = incoming.Header
			s.Header.Flags &^= FlagRulesetsOnly
			s.ExtraSalts = slices.Clone(incoming.ExtraSalts)
		} else if s.Header.GlobalSalt != incoming.Header.GlobalSalt {
			if overwrite {
				oldPrimary := SaltEntry{GlobalSalt: s.Header.GlobalSalt, Argon2: s.Header.Argon2}
				oldExtras := s.ExtraSalts
				s.Header = incoming.Header
				s.Header.Flags &^= FlagRulesetsOnly
				s.ExtraSalts = nil
				for _, es := range incoming.ExtraSalts {
					s.addExtraSalt(es)
				}
				s.addExtraSalt(oldPrimary)
				for _, es := range oldExtras {
					s.addExtraSalt(es)
				}
			} else {
				s.addExtraSalt(SaltEntry{GlobalSalt: incoming.Header.GlobalSalt, Argon2: incoming.Header.Argon2})
				for _, es := range incoming.ExtraSalts {
					s.addExtraSalt(es)
				}
			}
		} else {
			for _, es := range incoming.ExtraSalts {
				s.addExtraSalt(es)
			}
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
		Header:     s.Header,
		ExtraSalts: slices.Clone(s.ExtraSalts),
		Rulesets:   make(map[string]ruleset.Ruleset, len(s.Rulesets)),
		Rows:       slices.Clone(s.Rows),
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

func openRowWithKeyring(kr *Keyring, row *Row) (*crypto.StoreKeys, crypto.EnvelopeFrame, bool) {
	if kr == nil || len(kr.All) == 0 {
		return nil, crypto.EnvelopeFrame{}, false
	}
	for _, k := range kr.All {
		rowKey := k.RowKey(row.LookupID)
		frame, err := crypto.OpenEnvelopeFrame(row.Envelope, rowKey, row.Nonce, row.LookupID)
		if err == nil {
			return k, frame, true
		}
	}
	return nil, crypto.EnvelopeFrame{}, false
}

func isRealRow(kr *Keyring, row *Row) bool {
	_, _, ok := openRowWithKeyring(kr, row)
	return ok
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
