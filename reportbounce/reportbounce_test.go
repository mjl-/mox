package reportbounce

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/mjl-/mox/config"
	"github.com/mjl-/mox/dmarcdb"
	"github.com/mjl-/mox/dns"
	"github.com/mjl-/mox/mlog"
	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/smtp"
	"github.com/mjl-/mox/tlsrptdb"
)

var pkglog = mlog.New("reportbounce", nil)

func ours(d dns.Domain) bool {
	return d.ASCII == "mail.mox.example" || d.ASCII == "mox.example"
}

func crlf(s string) string {
	return strings.ReplaceAll(s, "\n", "\r\n")
}

// Bounce in the style of a large provider: the human-readable part is
// multipart/alternative, which a strict DSN parser rejects.
func bounce(subject, originalHeaders, status string) string {
	s := `From: postmaster@remote.example
To: postmaster@mail.mox.example
Subject: ` + subject + `
MIME-Version: 1.0
Content-Type: multipart/report; report-type=delivery-status; boundary="b1"

--b1
Content-Type: multipart/alternative; boundary="b2"

--b2
Content-Type: text/plain

Delivery has failed.
--b2
Content-Type: text/html

<p>Delivery has failed.</p>
--b2--

--b1
Content-Type: message/delivery-status

Reporting-MTA: dns; mx.remote.example

Final-Recipient: rfc822; dmarc@remote.example
Action: failed
Status: ` + status + `
Diagnostic-Code: smtp; 550 5.1.10 RESOLVER.ADR.RecipientNotFound

`
	if originalHeaders != "" {
		s += `--b1
Content-Type: text/rfc822-headers

` + originalHeaders + `
`
	}
	s += "--b1--\n"
	return crlf(s)
}

const reportSubj = "Report Domain: remote.example Submitter: mail.mox.example Report-ID: <abc>"

func TestRecipients(t *testing.T) {
	check := func(name, msg string, exp []string) {
		t.Helper()
		var got []string
		for _, a := range Recipients(pkglog.Logger, strings.NewReader(msg), ours) {
			got = append(got, a.String())
		}
		if strings.Join(got, ",") != strings.Join(exp, ",") {
			t.Fatalf("%s: got %v, expected %v", name, got, exp)
		}
	}

	dead := []string{"dmarc@remote.example"}

	ourHeaders := "From: postmaster@mail.mox.example\nTo: dmarc@remote.example\nSubject: " + reportSubj + "\n"
	check("dmarc report, original headers", bounce("Undeliverable: "+reportSubj, ourHeaders, "5.1.10"), dead)

	tlsHeaders := "From: postmaster@mox.example\nTo: dmarc@remote.example\nSubject: Report Domain: remote.example Submitter: mox.example Report-ID: <x>\nTLS-Report-Domain: remote.example\n"
	check("tls report", bounce("Undeliverable", tlsHeaders, "5.1.1"), dead)

	check("no original, subject", bounce("Undeliverable: "+reportSubj, "", "5.1.10"), dead)

	check("temporary failure", bounce("Undeliverable: "+reportSubj, ourHeaders, "4.4.7"), nil)

	userHeaders := "From: alex@mox.example\nTo: dmarc@remote.example\nSubject: hi\n"
	check("regular message", bounce("Undeliverable: hi", userHeaders, "5.1.10"), nil)

	// Original from someone else, even with report subject.
	otherHeaders := "From: postmaster@other.example\nTo: dmarc@remote.example\nSubject: Report Domain: remote.example Submitter: other.example Report-ID: <x>\n"
	check("not our report", bounce("Undeliverable", otherHeaders, "5.1.10"), nil)

	check("other submitter in subject", bounce("Undeliverable: Report Domain: remote.example Submitter: other.example Report-ID: <x>", "", "5.1.10"), nil)

	check("not a dsn", crlf("From: a@remote.example\nSubject: "+reportSubj+"\n\nhi\n"), nil)
}

func TestSuppress(t *testing.T) {
	mox.Context = context.Background()
	mox.Shutdown, mox.ShutdownCancel = context.WithCancel(mox.Context)
	defer mox.ShutdownCancel()
	mox.Conf.Static.DataDir = t.TempDir()
	mox.Conf.Static.HostnameDomain = dns.Domain{ASCII: "mail.mox.example"}
	mox.Conf.Dynamic.Domains = map[string]config.Domain{"mox.example": {}}

	if err := dmarcdb.Init(); err != nil {
		t.Fatalf("dmarcdb init: %v", err)
	}
	defer dmarcdb.Close()
	if err := tlsrptdb.Init(); err != nil {
		t.Fatalf("tlsrptdb init: %v", err)
	}
	defer tlsrptdb.Close()

	ctx := context.Background()
	addr := smtp.Path{Localpart: "dmarc", IPDomain: dns.IPDomain{Domain: dns.Domain{ASCII: "remote.example"}}}

	// Expired entry from earlier, must be extended, not fail on the unique index.
	old := dmarcdb.SuppressAddress{ReportingAddress: addr.String(), Until: time.Now().Add(-time.Hour), Comment: "old"}
	if err := dmarcdb.SuppressAdd(ctx, &old); err != nil {
		t.Fatalf("adding old entry: %v", err)
	}

	for range 2 {
		if err := Suppress(ctx, pkglog, addr, "test"); err != nil {
			t.Fatalf("suppress: %v", err)
		}
	}

	dl, err := dmarcdb.SuppressList(ctx)
	if err != nil || len(dl) != 1 || dl[0].ReportingAddress != "dmarc@remote.example" || time.Until(dl[0].Until) < SuppressPeriod-time.Minute {
		t.Fatalf("dmarc suppress list: %v %#v", err, dl)
	}
	tl, err := tlsrptdb.SuppressList(ctx)
	if err != nil || len(tl) != 1 || tl[0].ReportingAddress != "dmarc@remote.example" || time.Until(tl[0].Until) < SuppressPeriod-time.Minute {
		t.Fatalf("tls suppress list: %v %#v", err, tl)
	}
}
