// Package reportbounce recognizes bounces for outgoing DMARC and TLS reports,
// and puts the reporting addresses that permanently fail on the DMARC and TLS
// report suppression lists, so we stop sending reports to dead addresses.
//
// Many domains publish a "rua" address that doesn't exist. Remote mail servers
// often accept our report and send a bounce (DSN) later. Without this package,
// such bounces arrive in the postmaster mailbox every day.
package reportbounce

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/textproto"
	"strings"
	"time"

	"github.com/mjl-/bstore"

	"github.com/mjl-/mox/dmarcdb"
	"github.com/mjl-/mox/dns"
	"github.com/mjl-/mox/dsn"
	"github.com/mjl-/mox/message"
	"github.com/mjl-/mox/mlog"
	"github.com/mjl-/mox/smtp"
	"github.com/mjl-/mox/tlsrptdb"
)

// SuppressPeriod is how long a bouncing reporting address is suppressed. After
// the period, we try again, in case the domain fixed its reporting address.
var SuppressPeriod = 30 * 24 * time.Hour

// Recipients parses msg as a delivery status notification for one of our
// outgoing DMARC or TLS reports, and returns the reporting addresses that
// permanently failed. A nil result means msg is not a bounce for one of our
// reports, or has no permanent failures.
//
// ourDomain reports whether a domain is our hostname or one of our configured
// domains. Reports are sent from postmaster at such a domain.
//
// Parsing is lenient: some large mail providers send DSNs with a
// multipart/alternative human-readable part, which a strict DSN parser rejects.
func Recipients(elog *slog.Logger, msg io.ReaderAt, ourDomain func(dns.Domain) bool) []smtp.Path {
	log := mlog.New("reportbounce", elog)

	part, err := message.Parse(log.Logger, false, msg)
	if err != nil || part.MediaType != "MULTIPART" || part.MediaSubType != "REPORT" {
		return nil
	}
	if err := part.Walk(log.Logger, nil); err != nil {
		log.Debugx("walking dsn message", err)
		return nil
	}

	var status, original *message.Part
	var walk func(p *message.Part)
	walk = func(p *message.Part) {
		ct := p.MediaType + "/" + p.MediaSubType
		switch ct {
		case "MESSAGE/DELIVERY-STATUS", "MESSAGE/GLOBAL-DELIVERY-STATUS":
			if status == nil {
				status = p
			}
			return
		case "TEXT/RFC822-HEADERS", "MESSAGE/RFC822-HEADERS", "MESSAGE/GLOBAL-HEADERS", "MESSAGE/RFC822", "MESSAGE/GLOBAL":
			if original == nil {
				original = p
			}
			return
		}
		for i := range p.Parts {
			walk(&p.Parts[i])
		}
	}
	walk(&part)
	if status == nil {
		return nil
	}

	// Check the bounce is for one of our reports. Prefer the headers of the
	// original message, fall back to the subject of the DSN, which typically
	// includes the original subject.
	var isReport bool
	if original != nil {
		h, err := textproto.NewReader(bufio.NewReader(original.Reader())).ReadMIMEHeader()
		if err == nil || len(h) > 0 {
			isReport = fromOurPostmaster(h.Get("From"), ourDomain) && (reportSubject(h.Get("Subject"), ourDomain) || h.Get("Tls-Report-Domain") != "")
		}
	} else if part.Envelope != nil {
		isReport = reportSubject(part.Envelope.Subject, ourDomain)
	}
	if !isReport {
		return nil
	}

	m, err := dsn.Decode(status.Reader(), status.MediaSubType == "GLOBAL-DELIVERY-STATUS")
	if err != nil {
		log.Debugx("decoding delivery-status of report bounce", err)
		return nil
	}
	var l []smtp.Path
	for _, r := range m.Recipients {
		if r.Action != dsn.Failed || !strings.HasPrefix(r.Status, "5") {
			continue
		}
		addr := r.FinalRecipient
		if addr.IsZero() {
			addr = r.OriginalRecipient
		}
		if !addr.IsZero() {
			l = append(l, addr)
		}
	}
	return l
}

func fromOurPostmaster(from string, ourDomain func(dns.Domain) bool) bool {
	addrs, err := message.ParseAddressList(from)
	if err != nil || len(addrs) != 1 {
		return false
	}
	a := addrs[0]
	if !strings.EqualFold(a.User, "postmaster") {
		return false
	}
	d, err := dns.ParseDomain(a.Host)
	return err == nil && ourDomain(d)
}

// reportSubject checks for the subject we use for DMARC and TLS reports, with
// one of our domains as submitter. DSN subjects often prefix it, e.g. with
// "Undeliverable: ".
func reportSubject(subject string, ourDomain func(dns.Domain) bool) bool {
	i := strings.Index(subject, "Report Domain: ")
	if i < 0 {
		return false
	}
	_, rest, ok := strings.Cut(subject[i:], " Submitter: ")
	if !ok {
		return false
	}
	submitter, _, _ := strings.Cut(rest, " ")
	d, err := dns.ParseDomain(submitter)
	return err == nil && ourDomain(d)
}

// Suppress puts addr on both the DMARC and TLS report suppression lists for
// SuppressPeriod. An address already on a list gets its period extended.
func Suppress(ctx context.Context, log mlog.Log, addr smtp.Path, reason string) error {
	until := time.Now().Add(SuppressPeriod)
	comment := fmt.Sprintf("automatically added after bounce: %s", reason)
	ra := addr.String()

	if err := suppressDMARC(ctx, ra, until, comment); err != nil {
		return fmt.Errorf("adding to dmarc report suppress list: %v", err)
	}
	if err := suppressTLS(ctx, ra, until, comment); err != nil {
		return fmt.Errorf("adding to tls report suppress list: %v", err)
	}
	log.Info("suppressing reports to bouncing reporting address", slog.String("address", ra), slog.Time("until", until))
	return nil
}

func suppressDMARC(ctx context.Context, ra string, until time.Time, comment string) error {
	return dmarcdb.EvalDB.Write(ctx, func(tx *bstore.Tx) error {
		sa, err := bstore.QueryTx[dmarcdb.SuppressAddress](tx).FilterNonzero(dmarcdb.SuppressAddress{ReportingAddress: ra}).Get()
		if err == bstore.ErrAbsent {
			return tx.Insert(&dmarcdb.SuppressAddress{ReportingAddress: ra, Until: until, Comment: comment})
		} else if err != nil {
			return err
		}
		if sa.Until.Before(until) {
			sa.Until = until
			sa.Comment = comment
			return tx.Update(&sa)
		}
		return nil
	})
}

func suppressTLS(ctx context.Context, ra string, until time.Time, comment string) error {
	return tlsrptdb.ResultDB.Write(ctx, func(tx *bstore.Tx) error {
		sa, err := bstore.QueryTx[tlsrptdb.SuppressAddress](tx).FilterNonzero(tlsrptdb.SuppressAddress{ReportingAddress: ra}).Get()
		if err == bstore.ErrAbsent {
			return tx.Insert(&tlsrptdb.SuppressAddress{ReportingAddress: ra, Until: until, Comment: comment})
		} else if err != nil {
			return err
		}
		if sa.Until.Before(until) {
			sa.Until = until
			sa.Comment = comment
			return tx.Update(&sa)
		}
		return nil
	})
}
