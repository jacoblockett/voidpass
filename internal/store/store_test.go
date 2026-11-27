package store

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/jacoblockett/voidpass/internal/crypto"
	"github.com/jacoblockett/voidpass/internal/ruleset"
)

func testParams() crypto.Argon2Params {
	return crypto.Argon2Params{Memory: 8 * 1024, Iterations: 1, Threads: 1}
}

func TestStoreSaveLoadUpsertDeleteAndChaff(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "store")

	st, err := New(testParams(), 40)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := crypto.DeriveStoreKeys("secret-master", st.Header.GlobalSalt[:], st.Header.Argon2)
	if err != nil {
		t.Fatal(err)
	}

	st.Rulesets["banking"] = ruleset.Ruleset{Length: 16, Charset: ruleset.PresetAlnum}

	lid := keys.LookupID("bank.example.com")
	var rotSalt [crypto.RotSaltSize]byte
	_ = crypto.RandomBytes(rotSalt[:])
	now := time.Now().Unix()

	payload := crypto.EnvelopePayload{
		Rotated:       true,
		Expires:       "90d",
		Note:          "checking account",
		RecoveryCodes: []string{"REC-1", "REC-2"},
		TOTP:          "JBSWY3DPEHPK3PXP",
	}

	if err := st.UpsertSite(keys, lid, rotSalt, now, "banking", payload); err != nil {
		t.Fatal(err)
	}
	if err := st.Save(path); err != nil {
		t.Fatal(err)
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Rows) != 41 {
		t.Fatalf("expected 41 rows (40 chaff + 1 real), got %d", len(loaded.Rows))
	}

	row, gotPayload, found, err := loaded.ReadSite(keys, lid)
	if err != nil || !found {
		t.Fatalf("ReadSite failed: found=%v err=%v", found, err)
	}
	if row.Ruleset != "banking" || gotPayload.Note != "checking account" || !gotPayload.Rotated {
		t.Fatalf("unexpected row/payload: row=%+v payload=%+v", row.Ruleset, gotPayload)
	}

	// Real ruleset ref count must only count real sites, never chaff decoys.
	if refs := loaded.CountRealRulesetRefs(keys, "banking"); refs != 1 {
		t.Fatalf("expected 1 real ref to banking, got %d", refs)
	}

	// Clear real refs (--force delete ruleset)
	cleared, err := loaded.ClearRealRulesetRefs(keys, "banking")
	if err != nil || cleared != 1 {
		t.Fatalf("expected 1 cleared ref, got %d err=%v", cleared, err)
	}
	if refs := loaded.CountRealRulesetRefs(keys, "banking"); refs != 0 {
		t.Fatalf("expected 0 refs after clear, got %d", refs)
	}

	// DeleteSite must replace row with fresh chaff (row count stays 41!)
	existed, err := loaded.DeleteSite(keys, lid)
	if err != nil || !existed {
		t.Fatalf("DeleteSite failed: existed=%v err=%v", existed, err)
	}
	if len(loaded.Rows) != 41 {
		t.Fatalf("DeleteSite changed row count to %d (want 41)", len(loaded.Rows))
	}
	if _, _, stillThere, _ := loaded.ReadSite(keys, lid); stillThere {
		t.Fatalf("deleted site should no longer exist")
	}
}

func TestSelectiveExportAndBlindImportMerge(t *testing.T) {
	stA, err := New(testParams(), 20)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := crypto.DeriveStoreKeys("master", stA.Header.GlobalSalt[:], stA.Header.Argon2)
	if err != nil {
		t.Fatal(err)
	}

	stA.Rulesets["corp"] = ruleset.Ruleset{Length: 16, Charset: ruleset.PresetAlnum}
	lid1 := keys.LookupID("github.com")
	lid2 := keys.LookupID("corp.example.com")
	var rs1, rs2 [crypto.RotSaltSize]byte
	_ = crypto.RandomBytes(rs1[:])
	_ = crypto.RandomBytes(rs2[:])

	_ = stA.UpsertSite(keys, lid1, rs1, 1000, "", crypto.EnvelopePayload{Note: "v1"})
	_ = stA.UpsertSite(keys, lid2, rs2, 1000, "corp", crypto.EnvelopePayload{Note: "corp"})

	// Selective export of only corp.example.com must include corp ruleset + fresh chaff.
	selBytes, found, err := stA.ExportSelective(keys, [][crypto.LookupIDSize]byte{lid2}, 30)
	if err != nil || found != 1 {
		t.Fatalf("ExportSelective failed: found=%d err=%v", found, err)
	}
	selStore, err := Decode(selBytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(selStore.Rows) < 31 {
		t.Fatalf("expected >= 31 padded rows, got %d", len(selStore.Rows))
	}
	if _, ok := selStore.Rulesets["corp"]; !ok {
		t.Fatalf("selective export missing referenced ruleset 'corp'")
	}

	// Bootstrap Device B from full export, then rotate github.com on B and blind-merge back into A.
	fullBytes, err := stA.ExportFull(keys)
	if err != nil {
		t.Fatal(err)
	}
	incB, err := Decode(fullBytes)
	if err != nil {
		t.Fatal(err)
	}
	stB := &Store{}
	if _, err := stB.Import(incB, true, false, nil); err != nil {
		t.Fatal(err)
	}

	var rs1New [crypto.RotSaltSize]byte
	_ = crypto.RandomBytes(rs1New[:])
	_ = stB.UpsertSite(keys, lid1, rs1New, 2000, "", crypto.EnvelopePayload{Rotated: true, Note: "v2-from-B"})

	bBytes, err := stB.ExportFull(keys)
	if err != nil {
		t.Fatal(err)
	}
	decB, _ := Decode(bBytes)
	res, err := stA.Import(decB, false, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.RowsUpdated < 1 {
		t.Fatalf("expected newer row from B to update A: %+v", res)
	}
	_, payload, ok, err := stA.ReadSite(keys, lid1)
	if err != nil || !ok || payload.Note != "v2-from-B" {
		t.Fatalf("blind merge did not retain newer row: ok=%v err=%v payload=%+v", ok, err, payload)
	}

	// Rulesets-only export imports even across stores with different global_salt.
	rsOnlyBytes, err := stA.ExportRulesetsOnly()
	if err != nil {
		t.Fatal(err)
	}
	rsOnly, err := Decode(rsOnlyBytes)
	if err != nil {
		t.Fatal(err)
	}
	stC, _ := New(testParams(), 5)
	if _, err := stC.Import(rsOnly, false, false, nil); err != nil {
		t.Fatalf("rulesets-only import failed: %v", err)
	}
	if _, ok := stC.Rulesets["corp"]; !ok {
		t.Fatalf("rulesets-only import did not add 'corp'")
	}

	// Full import between two independent stores with different global_salt must error cleanly.
	if _, err := stC.Import(decB, false, false, nil); !errors.Is(err, ErrDifferentGlobalSalt) {
		t.Fatalf("expected ErrDifferentGlobalSalt, got %v", err)
	}
}

func TestFindSitesByAddressSiteTag(t *testing.T) {
	st, err := New(testParams(), 30)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := crypto.DeriveStoreKeys("master", st.Header.GlobalSalt[:], st.Header.Argon2)
	if err != nil {
		t.Fatal(err)
	}

	tagZoom := keys.SiteTag("zoom.us")
	tagOther := keys.SiteTag("example.com")

	addAccount := func(addr, user, email, tag string) {
		seed := user
		if seed == "" {
			seed = email
		}
		key := addr
		if seed != "" {
			key = addr + "\x00" + seed
		}
		lid := keys.LookupID(key)
		var rs [crypto.RotSaltSize]byte
		_ = crypto.RandomBytes(rs[:])
		if err := st.UpsertSite(keys, lid, rs, 1000, "", crypto.EnvelopePayload{
			SiteTag:  tag,
			Username: user,
			Email:    email,
			Note:     "note-" + seed,
		}); err != nil {
			t.Fatal(err)
		}
	}

	addAccount("zoom.us", "", "", tagZoom)
	addAccount("zoom.us", "", "studio1@corp.com", tagZoom)
	addAccount("zoom.us", "studio2", "studio2@corp.com", tagZoom)
	addAccount("example.com", "admin", "", tagOther)

	matches := st.FindSitesByAddress(keys, "zoom.us")
	if len(matches) != 3 {
		t.Fatalf("expected 3 zoom.us accounts, got %d", len(matches))
	}
	if matches[0].Payload.Username != "" || matches[0].Payload.Email != "" ||
		matches[1].Payload.Email != "studio1@corp.com" || matches[2].Payload.Username != "studio2" {
		t.Fatalf("unexpected account order: %+v, %+v, %+v",
			matches[0].Payload, matches[1].Payload, matches[2].Payload)
	}

	if none := st.FindSitesByAddress(keys, "unknown.example.org"); len(none) != 0 {
		t.Fatalf("expected 0 matches for unknown site, got %d", len(none))
	}
}

func TestCompressedMultiChunkUnlimitedStorage(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "store")

	st, err := New(testParams(), 20)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := crypto.DeriveStoreKeys("master-pw", st.Header.GlobalSalt[:], st.Header.Argon2)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Repetitive 6 KB text note compresses cleanly into a single row!
	lidComp := keys.LookupID("notes.example.com")
	var rs1 [crypto.RotSaltSize]byte
	_ = crypto.RandomBytes(rs1[:])
	bigRepetitive := ""
	for range 200 {
		bigRepetitive += "Quarterly rotation note line for example site.\n"
	}
	beforeRows := len(st.Rows)
	if err := st.UpsertSite(keys, lidComp, rs1, 1000, "", crypto.EnvelopePayload{
		SiteTag: keys.SiteTag("notes.example.com"),
		Name:    "Notes",
		Note:    bigRepetitive,
	}); err != nil {
		t.Fatalf("UpsertSite repetitive note failed: %v", err)
	}
	if len(st.Rows) != beforeRows+1 {
		t.Fatalf("expected compressible note to fit in 1 row, rows grew by %d", len(st.Rows)-beforeRows)
	}

	// 2. High-entropy ~8 KB payload forces multiple linked continuation chunks.
	rawRand := make([]byte, 4096)
	_ = crypto.RandomBytes(rawRand)
	incompressible := make([]byte, 0, len(rawRand)*2)
	const hexChars = "0123456789abcdef"
	for _, b := range rawRand {
		incompressible = append(incompressible, hexChars[b>>4], hexChars[b&0x0f])
	}

	lidHuge := keys.LookupID("huge.example.com")
	var rs2 [crypto.RotSaltSize]byte
	_ = crypto.RandomBytes(rs2[:])
	hugePayload := crypto.EnvelopePayload{
		SiteTag:       keys.SiteTag("huge.example.com"),
		Name:          "Huge",
		Username:      "alice",
		Note:          string(incompressible),
		RecoveryCodes: []string{"REC-1", "REC-2", "REC-3"},
	}
	rowsBeforeHuge := len(st.Rows)
	if err := st.UpsertSite(keys, lidHuge, rs2, 2000, "", hugePayload); err != nil {
		t.Fatalf("UpsertSite huge multi-chunk failed: %v", err)
	}
	if len(st.Rows) <= rowsBeforeHuge+1 {
		t.Fatalf("expected multiple continuation rows for incompressible 8KB note, rows grew by %d", len(st.Rows)-rowsBeforeHuge)
	}

	// MutateChaff repeatedly must NEVER corrupt continuation chunks.
	for range 10 {
		if err := st.MutateChaff(keys); err != nil {
			t.Fatal(err)
		}
	}

	// Save, reload, ReadSite, and FindSitesByAddress must all reassemble the exact payload.
	if err := st.Save(path); err != nil {
		t.Fatal(err)
	}
	reloaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	_, gotHuge, found, err := reloaded.ReadSite(keys, lidHuge)
	if err != nil || !found || gotHuge.Note != hugePayload.Note || gotHuge.Username != "alice" {
		t.Fatalf("ReadSite huge mismatch: found=%v err=%v len=%d wantLen=%d", found, err, len(gotHuge.Note), len(hugePayload.Note))
	}

	// FindSitesByAddress must return ONLY the 1 primary match (never continuation chunks as separate sites).
	matches := reloaded.FindSitesByAddress(keys, "huge.example.com")
	if len(matches) != 1 || matches[0].Payload.Note != hugePayload.Note {
		t.Fatalf("FindSitesByAddress expected 1 reassembled match, got %d", len(matches))
	}

	// Selective export + blind import preserves the entire multi-chunk chain!
	selBytes, selFound, err := reloaded.ExportSelective(keys, [][crypto.LookupIDSize]byte{lidHuge}, 15)
	if err != nil || selFound != 1 {
		t.Fatalf("ExportSelective huge failed: found=%d err=%v", selFound, err)
	}
	incSel, err := Decode(selBytes)
	if err != nil {
		t.Fatal(err)
	}
	stB := &Store{}
	if _, err := stB.Import(incSel, true, false, nil); err != nil {
		t.Fatal(err)
	}
	_, gotB, okB, err := stB.ReadSite(keys, lidHuge)
	if err != nil || !okB || gotB.Note != hugePayload.Note {
		t.Fatalf("blind import of multi-chunk site failed: ok=%v err=%v len=%d", okB, err, len(gotB.Note))
	}

	// DeleteSite chaffs primary + all continuation chunks.
	if deleted, err := reloaded.DeleteSite(keys, lidHuge); err != nil || !deleted {
		t.Fatalf("DeleteSite huge failed: deleted=%v err=%v", deleted, err)
	}
	if _, _, stillThere, _ := reloaded.ReadSite(keys, lidHuge); stillThere {
		t.Fatalf("deleted huge site should not exist")
	}
}
