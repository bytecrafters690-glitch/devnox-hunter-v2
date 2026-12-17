package server

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"mime"
	"net"
	"net/http"
	"net/smtp"
	"os"
	"strconv"
	"strings"
	"time"
)

// mailConfig is the resolved SMTP + public-URL configuration used to send
// password-reset mail. Values live in the settings table (admin editable) and
// fall back to ARTEX_SMTP_* / ARTEX_APP_BASE_URL environment variables.
type mailConfig struct {
	Host      string
	Port      int
	User      string
	Pass      string
	From      string
	FromName  string
	Security  string // "tls" (implicit, 465), "starttls" (587/25), or "none"
	BaseURL   string // absolute public origin for reset links; empty = derive from request
}

// settingOr returns the settings value, else the env var, else def.
func (s *Server) settingOr(key, envKey, def string) string {
	if s.m != nil && s.m.pg != nil {
		if v, ok, err := s.m.pg.GetSetting(key); err == nil && ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	if envKey != "" {
		if v := strings.TrimSpace(os.Getenv(envKey)); v != "" {
			return v
		}
	}
	return def
}

// mailConfig resolves the current SMTP configuration. Security defaults to
// implicit TLS on port 465, and STARTTLS elsewhere.
func (s *Server) mailConfig() mailConfig {
	c := mailConfig{
		Host:     s.settingOr("mail_smtp_host", "ARTEX_SMTP_HOST", ""),
		User:     s.settingOr("mail_smtp_user", "ARTEX_SMTP_USER", ""),
		Pass:     s.settingOr("mail_smtp_pass", "ARTEX_SMTP_PASS", ""),
		From:     s.settingOr("mail_smtp_from", "ARTEX_SMTP_FROM", ""),
		FromName: s.settingOr("mail_smtp_from_name", "ARTEX_SMTP_FROM_NAME", "DEVNOX HUNTER"),
		Security: strings.ToLower(s.settingOr("mail_smtp_security", "ARTEX_SMTP_SECURITY", "")),
		BaseURL:  strings.TrimRight(s.settingOr("app_base_url", "ARTEX_APP_BASE_URL", ""), "/"),
	}
	if p := s.settingOr("mail_smtp_port", "ARTEX_SMTP_PORT", ""); p != "" {
		if n, err := strconv.Atoi(p); err == nil && n > 0 {
			c.Port = n
		}
	}
	if c.Port == 0 {
		c.Port = 465
	}
	if c.Security == "" {
		if c.Port == 465 {
			c.Security = "tls"
		} else {
			c.Security = "starttls"
		}
	}
	if c.From == "" {
		c.From = c.User
	}
	return c
}

// smtpReady reports whether outgoing mail can be attempted at all.
func (c mailConfig) ready() bool { return c.Host != "" && c.From != "" }

// headSafe strips CR/LF so a value can never inject extra header lines.
func headSafe(v string) string {
	return strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, v)
}

// sendMail delivers a plain-text + HTML message. It supports implicit TLS
// (port 465) and STARTTLS. Errors are returned for logging by the caller; the
// public API never reveals them to avoid disclosing account existence.
func (s *Server) sendMail(to, subject, textBody, htmlBody string) error {
	c := s.mailConfig()
	if !c.ready() {
		return fmt.Errorf("mail is not configured (set mail_smtp_host and mail_smtp_from)")
	}
	to = strings.TrimSpace(headSafe(to))
	if to == "" {
		return fmt.Errorf("empty recipient")
	}

	var msg bytes.Buffer
	boundary := "devnoxhp-" + strconv.FormatInt(int64(len(textBody)+len(htmlBody)+len(subject)), 10)
	fmt.Fprintf(&msg, "From: %s\r\n", formatAddr(c.FromName, c.From))
	fmt.Fprintf(&msg, "To: %s\r\n", to)
	fmt.Fprintf(&msg, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", headSafe(subject)))
	fmt.Fprintf(&msg, "MIME-Version: 1.0\r\n")
	fmt.Fprintf(&msg, "Content-Type: multipart/alternative; boundary=%q\r\n", boundary)
	fmt.Fprintf(&msg, "\r\n")
	fmt.Fprintf(&msg, "--%s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n%s\r\n", boundary, textBody)
	fmt.Fprintf(&msg, "--%s\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n%s\r\n", boundary, htmlBody)
	fmt.Fprintf(&msg, "--%s--\r\n", boundary)

	addr := net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
	tlsCfg := &tls.Config{ServerName: c.Host, MinVersion: tls.VersionTLS12}

	var client *smtp.Client
	var err error
	if c.Security == "tls" {
		conn, derr := tls.DialWithDialer(&net.Dialer{Timeout: 20 * time.Second}, "tcp", addr, tlsCfg)
		if derr != nil {
			return derr
		}
		client, err = smtp.NewClient(conn, c.Host)
		if err != nil {
			conn.Close()
			return err
		}
	} else {
		client, err = smtp.Dial(addr)
		if err != nil {
			return err
		}
		if c.Security == "starttls" {
			if ok, _ := client.Extension("STARTTLS"); ok {
				if err := client.StartTLS(tlsCfg); err != nil {
					client.Close()
					return err
				}
			}
		}
	}
	defer client.Close()

	if c.User != "" {
		if ok, _ := client.Extension("AUTH"); ok {
			if err := client.Auth(smtp.PlainAuth("", c.User, c.Pass, c.Host)); err != nil {
				return err
			}
		}
	}
	if err := client.Mail(c.From); err != nil {
		return err
	}
	if err := client.Rcpt(to); err != nil {
		return err
	}
	w, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg.Bytes()); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return client.Quit()
}

// formatAddr renders "Name <addr>" with the name quoted when MIME requires it.
func formatAddr(name, addr string) string {
	name = headSafe(strings.TrimSpace(name))
	if name == "" {
		return addr
	}
	return mime.QEncoding.Encode("utf-8", name) + " <" + addr + ">"
}

// requestBaseURL derives an absolute origin from the request, used only when no
// app_base_url setting is configured. It does not trust X-Forwarded-Host.
func requestBaseURL(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if p := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]); p == "https" || p == "http" {
		scheme = p
	}
	if r.Host == "" {
		return ""
	}
	return scheme + "://" + r.Host
}
