package store

import (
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
	kr, err := st.DeriveKeyring("secret-master")
	if err != nil {
		t.Fatal(err)
	}

	st.Rulesets["banking"] = ruleset.Ruleset{Length: 16, Charset: ruleset.PresetAlnum}

	lid := kr.Primary.LookupID("bank.example.com")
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

	if err := st.UpsertSite(kr, lid, rotSalt, now, "banking", payload); err != nil {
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

	row, gotPayload, found, err := loaded.ReadSite(kr, lid)
	if err != nil || !found {
		t.Fatalf("ReadSite failed: found=%v err=%v", found, err)
	}
	if row.Ruleset != "banking" || gotPayload.Note != "checking account" || !gotPayload.Rotated {
		t.Fatalf("unexpected row/payload: row=%+v payload=%+v", row.Ruleset, gotPayload)
	}

	// Real ruleset ref count must only count real sites, never chaff decoys.
	if refs := loaded.CountRealRulesetRefs(kr, "banking"); refs != 1 {
		t.Fatalf("expected 1 real ref to banking, got %d", refs)
	}

	// Clear real refs (--force delete ruleset)
	cleared, err := loaded.ClearRealRulesetRefs(kr, "banking")
	if err != nil || cleared != 1 {
		t.Fatalf("expected 1 cleared ref, got %d err=%v", cleared, err)
	}
	if refs := loaded.CountRealRulesetRefs(kr, "banking"); refs != 0 {
		t.Fatalf("expected 0 refs after clear, got %d", refs)
	}

	// DeleteSite must replace row with fresh chaff (row count stays 41!)
	existed, err := loaded.DeleteSite(kr, lid)
	if err != nil || !existed {
		t.Fatalf("DeleteSite failed: existed=%v err=%v", existed, err)
	}
	if len(loaded.Rows) != 41 {
		t.Fatalf("DeleteSite changed row count to %d (want 41)", len(loaded.Rows))
	}
	if _, _, stillThere, _ := loaded.ReadSite(kr, lid); stillThere {
		t.Fatalf("deleted site should no longer exist")
	}
}

func TestSelectiveExportAndBlindImportMerge(t *testing.T) {
	stA, err := New(testParams(), 20)
	if err != nil {
		t.Fatal(err)
	}
	krA, err := stA.DeriveKeyring("master")
	if err != nil {
		t.Fatal(err)
	}

	stA.Rulesets["corp"] = ruleset.Ruleset{Length: 16, Charset: ruleset.PresetAlnum}
	lid1 := krA.Primary.LookupID("github.com")
	lid2 := krA.Primary.LookupID("corp.example.com")
	var rs1, rs2 [crypto.RotSaltSize]byte
	_ = crypto.RandomBytes(rs1[:])
	_ = crypto.RandomBytes(rs2[:])

	_ = stA.UpsertSite(krA, lid1, rs1, 1000, "", crypto.EnvelopePayload{SiteTag: krA.Primary.SiteTag("github.com"), Note: "v1"})
	_ = stA.UpsertSite(krA, lid2, rs2, 1000, "corp", crypto.EnvelopePayload{SiteTag: krA.Primary.SiteTag("corp.example.com"), Note: "corp"})

	// Selective export of only corp.example.com must include corp ruleset + fresh chaff.
	selBytes, found, err := stA.ExportSelective(krA, [][crypto.LookupIDSize]byte{lid2}, 30)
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
	fullBytes, err := stA.ExportFull(krA)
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
	_ = stB.UpsertSite(krA, lid1, rs1New, 2000, "", crypto.EnvelopePayload{SiteTag: krA.Primary.SiteTag("github.com"), Rotated: true, Note: "v2-from-B"})

	bBytes, err := stB.ExportFull(krA)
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
	_, payload, ok, err := stA.ReadSite(krA, lid1)
	if err != nil || !ok || payload.Note != "v2-from-B" {
		t.Fatalf("blind merge did not retain newer row: ok=%v err=%v payload=%+v", ok, err, payload)
	}

	// Rulesets-only export imports across stores with different global_salt without adding ExtraSalts.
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
	if len(stC.ExtraSalts) != 0 {
		t.Fatalf("rulesets-only import should not add ExtraSalts, got %d", len(stC.ExtraSalts))
	}

	// Full import between two independent stores with different global_salt must succeed via ExtraSalts.
	if _, err := stC.Import(decB, false, false, nil); err != nil {
		t.Fatalf("cross-salt import failed: %v", err)
	}
	if len(stC.ExtraSalts) != 1 {
		t.Fatalf("expected 1 extra salt after cross-salt merge, got %d", len(stC.ExtraSalts))
	}
	krC, err := stC.DeriveKeyring("master")
	if err != nil {
		t.Fatal(err)
	}
	matchesC := stC.FindSitesByAddress(krC, "github.com")
	if len(matchesC) != 1 || matchesC[0].Payload.Note != "v2-from-B" {
		t.Fatalf("expected cross-salt github.com match on C, got %+v", matchesC)
	}
	// Wrong master password must NOT decrypt any imported rows!
	krWrong, err := stC.DeriveKeyring("wrong-master")
	if err != nil {
		t.Fatal(err)
	}
	if gotWrong := stC.FindSitesByAddress(krWrong, "github.com"); len(gotWrong) != 0 {
		t.Fatalf("wrong master password should not decrypt imported rows, got %+v", gotWrong)
	}
}

func TestFindSitesByAddressSiteTag(t *testing.T) {
	st, err := New(testParams(), 30)
	if err != nil {
		t.Fatal(err)
	}
	kr, err := st.DeriveKeyring("master")
	if err != nil {
		t.Fatal(err)
	}

	tagZoom := kr.Primary.SiteTag("zoom.us")
	tagOther := kr.Primary.SiteTag("example.com")

	addAccount := func(addr, user, email, tag string) {
		seed := user
		if seed == "" {
			seed = email
		}
		key := addr
		if seed != "" {
			key = addr + "\x00" + seed
		}
		lid := kr.Primary.LookupID(key)
		var rs [crypto.RotSaltSize]byte
		_ = crypto.RandomBytes(rs[:])
		if err := st.UpsertSite(kr, lid, rs, 1000, "", crypto.EnvelopePayload{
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

	matches := st.FindSitesByAddress(kr, "zoom.us")
	if len(matches) != 3 {
		t.Fatalf("expected 3 zoom.us accounts, got %d", len(matches))
	}
	if matches[0].Payload.Username != "" || matches[0].Payload.Email != "" ||
		matches[1].Payload.Email != "studio1@corp.com" || matches[2].Payload.Username != "studio2" {
		t.Fatalf("unexpected account order: %+v, %+v, %+v",
			matches[0].Payload, matches[1].Payload, matches[2].Payload)
	}

	if none := st.FindSitesByAddress(kr, "unknown.example.org"); len(none) != 0 {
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
	kr, err := st.DeriveKeyring("master-pw")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Repetitive 6 KB text note compresses cleanly into a single row!
	lidComp := kr.Primary.LookupID("notes.example.com")
	var rs1 [crypto.RotSaltSize]byte
	_ = crypto.RandomBytes(rs1[:])
	bigRepetitive := ""
	for range 200 {
		bigRepetitive += "Quarterly rotation note line for example site.\n"
	}
	beforeRows := len(st.Rows)
	if err := st.UpsertSite(kr, lidComp, rs1, 1000, "", crypto.EnvelopePayload{
		SiteTag: kr.Primary.SiteTag("notes.example.com"),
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

	lidHuge := kr.Primary.LookupID("huge.example.com")
	var rs2 [crypto.RotSaltSize]byte
	_ = crypto.RandomBytes(rs2[:])
	hugePayload := crypto.EnvelopePayload{
		SiteTag:       kr.Primary.SiteTag("huge.example.com"),
		Name:          "Huge",
		Username:      "alice",
		Note:          string(incompressible),
		RecoveryCodes: []string{"REC-1", "REC-2", "REC-3"},
	}
	rowsBeforeHuge := len(st.Rows)
	if err := st.UpsertSite(kr, lidHuge, rs2, 2000, "", hugePayload); err != nil {
		t.Fatalf("UpsertSite huge multi-chunk failed: %v", err)
	}
	if len(st.Rows) <= rowsBeforeHuge+1 {
		t.Fatalf("expected multiple continuation rows for incompressible 8KB note, rows grew by %d", len(st.Rows)-rowsBeforeHuge)
	}

	// MutateChaff repeatedly must NEVER corrupt continuation chunks.
	for range 10 {
		if err := st.MutateChaff(kr); err != nil {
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
	_, gotHuge, found, err := reloaded.ReadSite(kr, lidHuge)
	if err != nil || !found || gotHuge.Note != hugePayload.Note || gotHuge.Username != "alice" {
		t.Fatalf("ReadSite huge mismatch: found=%v err=%v len=%d wantLen=%d", found, err, len(gotHuge.Note), len(hugePayload.Note))
	}

	// FindSitesByAddress must return ONLY the 1 primary match (never continuation chunks as separate sites).
	matches := reloaded.FindSitesByAddress(kr, "huge.example.com")
	if len(matches) != 1 || matches[0].Payload.Note != hugePayload.Note {
		t.Fatalf("FindSitesByAddress expected 1 reassembled match, got %d", len(matches))
	}

	// Selective export + blind import preserves the entire multi-chunk chain!
	selBytes, selFound, err := reloaded.ExportSelective(kr, [][crypto.LookupIDSize]byte{lidHuge}, 15)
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
	_, gotB, okB, err := stB.ReadSite(kr, lidHuge)
	if err != nil || !okB || gotB.Note != hugePayload.Note {
		t.Fatalf("blind import of multi-chunk site failed: ok=%v err=%v len=%d", okB, err, len(gotB.Note))
	}

	// DeleteSite chaffs primary + all continuation chunks.
	if deleted, err := reloaded.DeleteSite(kr, lidHuge); err != nil || !deleted {
		t.Fatalf("DeleteSite huge failed: deleted=%v err=%v", deleted, err)
	}
	if _, _, stillThere, _ := reloaded.ReadSite(kr, lidHuge); stillThere {
		t.Fatalf("deleted huge site should not exist")
	}
}

func TestCrossSaltMergeDedupeContinuationAndTransitiveSync(t *testing.T) {
	dir := t.TempDir()
	pathA := filepath.Join(dir, "storeA")

	// Machine A and Machine B initialize completely independently (different global_salts).
	stA, err := New(testParams(), 15)
	if err != nil {
		t.Fatal(err)
	}
	krA, err := stA.DeriveKeyring("shared-master")
	if err != nil {
		t.Fatal(err)
	}
	stA.Rulesets["bank"] = ruleset.Ruleset{Length: 16, Charset: ruleset.PresetAlnum}

	var rsA1, rsA2 [crypto.RotSaltSize]byte
	_ = crypto.RandomBytes(rsA1[:])
	_ = crypto.RandomBytes(rsA2[:])
	_ = stA.UpsertSite(krA, krA.Primary.LookupID("github.com\x00alice"), rsA1, 1000, "", crypto.EnvelopePayload{
		SiteTag:  krA.Primary.SiteTag("github.com"),
		Username: "alice",
		Note:     "old-on-A",
	})
	_ = stA.UpsertSite(krA, krA.Primary.LookupID("only-a.example.com\x00usera"), rsA2, 1000, "bank", crypto.EnvelopePayload{
		SiteTag:  krA.Primary.SiteTag("only-a.example.com"),
		Username: "usera",
		Note:     "from-A",
	})

	stB, err := New(testParams(), 15)
	if err != nil {
		t.Fatal(err)
	}
	krB, err := stB.DeriveKeyring("shared-master")
	if err != nil {
		t.Fatal(err)
	}
	stB.Rulesets["bank"] = ruleset.Ruleset{Length: 16, Charset: ruleset.PresetAlnum}

	// Build a multi-chunk incompressible note on B to ensure continuation chains survive cross-salt merge.
	rawRand := make([]byte, 3000)
	_ = crypto.RandomBytes(rawRand)
	bigHex := make([]byte, 0, len(rawRand)*2)
	const hexChars = "0123456789abcdef"
	for _, b := range rawRand {
		bigHex = append(bigHex, hexChars[b>>4], hexChars[b&0x0f])
	}

	var rsB1, rsB2, rsB3 [crypto.RotSaltSize]byte
	_ = crypto.RandomBytes(rsB1[:])
	_ = crypto.RandomBytes(rsB2[:])
	_ = crypto.RandomBytes(rsB3[:])
	// Newer overlapping github.com (alice) on B + distinct github.com (bob) + multi-chunk site on B.
	_ = stB.UpsertSite(krB, krB.Primary.LookupID("github.com\x00alice"), rsB1, 2000, "", crypto.EnvelopePayload{
		SiteTag:  krB.Primary.SiteTag("github.com"),
		Username: "alice",
		Note:     "newer-on-B",
	})
	_ = stB.UpsertSite(krB, krB.Primary.LookupID("github.com\x00bob"), rsB2, 1500, "bank", crypto.EnvelopePayload{
		SiteTag:  krB.Primary.SiteTag("github.com"),
		Username: "bob",
		Note:     "bob-on-B",
	})
	_ = stB.UpsertSite(krB, krB.Primary.LookupID("big-b.example.com\x00big"), rsB3, 1500, "", crypto.EnvelopePayload{
		SiteTag:  krB.Primary.SiteTag("big-b.example.com"),
		Username: "big",
		Note:     string(bigHex),
	})

	// Export B and blind-merge into A, then Save + Load A.
	bRaw, err := stB.ExportFull(nil)
	if err != nil {
		t.Fatal(err)
	}
	incB, err := Decode(bRaw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stA.Import(incB, false, false, nil); err != nil {
		t.Fatalf("cross-salt import B into A failed: %v", err)
	}
	if err := stA.Save(pathA); err != nil {
		t.Fatal(err)
	}

	reloadedA, err := Load(pathA)
	if err != nil {
		t.Fatal(err)
	}
	if len(reloadedA.ExtraSalts) != 1 {
		t.Fatalf("expected 1 persisted ExtraSalt, got %d", len(reloadedA.ExtraSalts))
	}
	krMerged, err := reloadedA.DeriveKeyring("shared-master")
	if err != nil {
		t.Fatal(err)
	}

	// MutateChaff must never corrupt real rows from either primary or extra salt.
	for range 15 {
		if err := reloadedA.MutateChaff(krMerged); err != nil {
			t.Fatal(err)
		}
	}

	// github.com must show 2 deduplicated profiles: alice (newer-on-B with 1 duplicate ID) and bob (bob-on-B).
	ghMatches := reloadedA.FindSitesByAddress(krMerged, "github.com")
	if len(ghMatches) != 2 {
		t.Fatalf("expected 2 deduplicated github.com profiles, got %d: %+v", len(ghMatches), ghMatches)
	}
	if ghMatches[0].Payload.Username != "alice" || ghMatches[0].Payload.Note != "newer-on-B" || len(ghMatches[0].DuplicateIDs) != 1 {
		t.Fatalf("unexpected alice match: %+v", ghMatches[0])
	}
	if ghMatches[1].Payload.Username != "bob" || ghMatches[1].Payload.Note != "bob-on-B" {
		t.Fatalf("unexpected bob match: %+v", ghMatches[1])
	}

	// Multi-chunk site from B must reassemble cleanly after merge + chaff mutations.
	bigMatches := reloadedA.FindSitesByAddress(krMerged, "big-b.example.com")
	if len(bigMatches) != 1 || bigMatches[0].Payload.Note != string(bigHex) {
		t.Fatalf("multi-chunk site from B did not survive cross-salt merge (matches=%d)", len(bigMatches))
	}

	// CountRealRulesetRefs must count real sites across BOTH primary (only-a) and extra salt (bob).
	if refs := reloadedA.CountRealRulesetRefs(krMerged, "bank"); refs != 2 {
		t.Fatalf("expected 2 refs to 'bank' across primary+extra salt, got %d", refs)
	}

	// Transitive 3rd machine sync: export A (which has saltA + saltB) and import into independent Machine C.
	aMergedRaw, err := reloadedA.ExportFull(nil)
	if err != nil {
		t.Fatal(err)
	}
	incA, err := Decode(aMergedRaw)
	if err != nil {
		t.Fatal(err)
	}
	stC, err := New(testParams(), 5)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stC.Import(incA, false, false, nil); err != nil {
		t.Fatalf("transitive 3rd-machine cross-salt import failed: %v", err)
	}
	if len(stC.ExtraSalts) != 2 {
		t.Fatalf("expected 2 ExtraSalts on machine C, got %d", len(stC.ExtraSalts))
	}
	krC, err := stC.DeriveKeyring("shared-master")
	if err != nil {
		t.Fatal(err)
	}
	if got := stC.FindSitesByAddress(krC, "only-a.example.com"); len(got) != 1 || got[0].Payload.Note != "from-A" {
		t.Fatalf("machine C missing site from A: %+v", got)
	}
	if got := stC.FindSitesByAddress(krC, "big-b.example.com"); len(got) != 1 || got[0].Payload.Note != string(bigHex) {
		t.Fatalf("machine C missing multi-chunk site from B: matches=%d", len(got))
	}
}
