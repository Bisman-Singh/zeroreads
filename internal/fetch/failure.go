package fetch

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"syscall"
)

// failure is an exchange that failed. Go's HTTP client quotes what a server sent and could not be
// read, a header or a Location say, and a server can put the request's credentials or query there.
type failure struct {
	err     error
	url     string // of the request, without its query
	secrets []string
}

// Failure is err, why req failed, without the credentials req carried. Its quiet form names only the
// kind of failure. nil stays nil, and so does ErrTooLarge, which quotes nothing.
func Failure(req *http.Request, err error) error {
	if err == nil || errors.Is(err, ErrTooLarge) {
		return err
	}
	return &failure{err: err, url: bareURL(req.URL), secrets: credentials(req)}
}

func (f *failure) Error() string { return redactAll(f.err.Error(), secretForms(f.secrets)) }
func (f *failure) Unwrap() error { return f.err }

func (f *failure) Quiet() string {
	quiet := quietCause(f.err)
	var ue *url.Error
	if errors.As(f.err, &ue) {
		// The URL of the error can be one a redirect led to, so the request's is named.
		quiet = ue.Op + " " + f.url + ": " + quietCause(ue.Err)
	}
	return redactAll(quiet, secretForms(f.secrets))
}

// refused is a redirect that was not followed.
type refused struct{ why, quiet string }

func (r *refused) Error() string        { return ErrRedirect.Error() + ": " + r.why }
func (r *refused) Is(target error) bool { return target == ErrRedirect }

// Quiet leaves out the paths: a server can put anything into the one it redirects to.
func (r *refused) Quiet() string { return ErrRedirect.Error() + ": " + r.quiet }

// quietCause is why a request failed without what the server sent. Only errors whose text is the
// program's, the network's or the certificate check's own are given as they are.
func quietCause(err error) string {
	for e := err; e != nil; e = errors.Unwrap(e) {
		if q, ok := quietText(e); ok {
			return q
		}
	}
	for _, own := range []error{ErrTooLarge, io.ErrUnexpectedEOF, io.EOF, http.ErrSchemeMismatch, context.Canceled, context.DeadlineExceeded, os.ErrDeadlineExceeded} {
		if errors.Is(err, own) {
			return own.Error()
		}
	}
	var op *net.OpError
	var dns *net.DNSError
	var errno syscall.Errno
	var cert *tls.CertificateVerificationError
	var record tls.RecordHeaderError
	var timeout net.Error
	switch {
	case errors.As(err, &cert):
		return cert.Error()
	case errors.As(err, &record):
		return record.Error()
	case errors.As(err, &op) && (errors.As(op.Err, &errno) || errors.As(op.Err, &dns) || op.Op == "remote error"):
		return op.Error()
	case errors.As(err, &timeout) && timeout.Timeout():
		return "timed out"
	}
	return "the exchange failed; what it says is left out"
}
