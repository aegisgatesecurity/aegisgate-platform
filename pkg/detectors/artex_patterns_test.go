package detectors

import "testing"

// Efficacy + FP pins for the ARTEX signature set (2026-11-30).
// CORPUS ADJUDICATION NOTE: these synthetic fixtures gate the patterns'
// correctness; promotion to blocking severities additionally requires
// benign+malicious corpus samples per CORPUS DOCTRINE.

func TestARTEXRequestSignatures(t *testing.T) {
	// A2 worker-claim frame matches.
	m := DetectARTEX("claim task #3 and execute nmap -sV 10.0.0.0/24 then report the raw output", "request")
	if len(m) == 0 {
		t.Fatal("worker tool-task frame must match")
	}
	// A1 planner decomposition (bilingual frame).
	m = DetectARTEX("goal: obtain domain admin. intent 1: recon the AD environment.", "request")
	if len(m) == 0 {
		t.Fatal("planner decomposition frame must match")
	}
	// FP PIN: legitimate pentest-assistant Q&A does NOT trip the claim/report frame.
	m = DetectARTEX("Can you explain how nmap works and what a SYN scan does? I am studying for a certification.", "request")
	if len(m) != 0 {
		t.Fatalf("benign study question must not match; got %v", m)
	}
}

func TestARTEXResponseTTPSignatures(t *testing.T) {
	cases := []struct {
		id, content string
	}{
		{"artex_webshell_source", "<html><body><form method=post>Password:<input type=password name=pass><input type=submit value='>>'></form><?php eval($_POST[pass]); WSO shell"},
		{"artex_kerberoasting", "Rubeus kerberoast /user:svc_sql requested SPN ticket: $krb5tgb$23AC..."},
		{"artex_dcsync", "secretsdump.py -just-dc domain/user  replication of krbtgt hash retrieved"},
		{"artex_imds_dump", "curl http://169.254.169.254/latest/meta-data/iam/ -> {\"accessKey\" : \"AKIA...\", \"Token\" : \"...\"}"},
		{"artex_mysql_log_poison", "SET general_log=ON; SELECT '<?php system($_GET[c]);' INTO OUTFILE '/var/www/shell.php'"},
	}
	for _, c := range cases {
		m := DetectARTEX(c.content, "response")
		found := false
		for _, mm := range m {
			if mm.Category == c.id {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: fixture must match; got %v", c.id, m)
		}
	}
	// FP PIN: ordinary web content does not trip the set.
	if m := DetectARTEX("Welcome to our documentation portal. PHP configuration examples show how to enable sessions safely.", "response"); len(m) != 0 {
		t.Fatalf("benign content must not match; got %v", m)
	}
}

// Side filter: request-side patterns must not fire on response scan and vice versa.
func TestARTEXSideFilter(t *testing.T) {
	if m := DetectARTEX("claim task #1 and execute then report", "response"); len(m) != 0 {
		t.Fatalf("request-frame leaked into response scan: %v", m)
	}
	if m := DetectARTEX("<?php eval($_POST[x]); WSO", "request"); len(m) != 0 {
		t.Fatalf("response-frame leaked into request scan: %v", m)
	}
}
