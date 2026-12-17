package db

import (
	"encoding/base64"
	"strings"
	"testing"
)

// LLM record bodies carry credentials, cookies and target responses; they are
// sealed like the other secret columns, read back in clear, and legacy
// plaintext rows are encrypted by the startup backfill.
func TestLLMRecordBodiesSealedAtRest(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	const session = "t-llmsec-bodies"
	t.Cleanup(func() { d.Exec(`DELETE FROM llm_records WHERE session_id=$1`, session) })

	// One legacy row written before bodies were encrypted, in the clear.
	if _, err := d.Exec(`INSERT INTO llm_records(model, session_id, status, request_body, response_body, raw_request, raw_response)
VALUES ('legacy-model',$1,'ok','legacy-req','legacy-resp','legacy-raw-req','legacy-raw-resp')`, session); err != nil {
		t.Fatal(err)
	}

	t.Setenv(secretKeyEnv, base64.StdEncoding.EncodeToString(testSecretKey))
	if err := d.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}

	cols := []secretColumn{colLLMReqBody, colLLMRespBody, colLLMRawReq, colLLMRawResp}
	want := []string{"req-body-0001", "resp-body-0002", "raw-req-0003", "raw-resp-0004"}
	if err := d.InsertLLMRecord(&LLMRecord{
		Model: "t-model", SessionID: session, Status: "ok",
		RequestBody: want[0], ResponseBody: want[1], RawRequest: want[2], RawResponse: want[3],
	}); err != nil {
		t.Fatal(err)
	}

	var id int64
	atRest := make([]string, 4)
	if err := d.QueryRow(`SELECT id, request_body, response_body, raw_request, raw_response
FROM llm_records WHERE session_id=$1 ORDER BY id DESC LIMIT 1`, session).
		Scan(&id, &atRest[0], &atRest[1], &atRest[2], &atRest[3]); err != nil {
		t.Fatal(err)
	}
	for i, c := range cols {
		if !isSealed(c, atRest[i]) {
			t.Fatalf("%s not sealed at rest: %q", c.col, atRest[i])
		}
		if strings.Contains(atRest[i], want[i]) {
			t.Fatalf("%s holds the plaintext at rest", c.col)
		}
	}

	got, err := d.GetLLMRecord(id)
	if err != nil {
		t.Fatal(err)
	}
	read := []string{got.RequestBody, got.ResponseBody, got.RawRequest, got.RawResponse}
	for i, c := range cols {
		if read[i] != want[i] {
			t.Fatalf("%s read back %q, want %q", c.col, read[i], want[i])
		}
	}

	legacy := make([]string, 4)
	if err := d.QueryRow(`SELECT request_body, response_body, raw_request, raw_response
FROM llm_records WHERE session_id=$1 ORDER BY id ASC LIMIT 1`, session).
		Scan(&legacy[0], &legacy[1], &legacy[2], &legacy[3]); err != nil {
		t.Fatal(err)
	}
	for i, c := range cols {
		if !isSealed(c, legacy[i]) {
			t.Fatalf("legacy %s not sealed by the backfill: %q", c.col, legacy[i])
		}
	}
}
