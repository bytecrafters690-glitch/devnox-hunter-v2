-- Step 12 follow-up: seed chain_rules so chain_engine has rules to match.
-- Pairs are ordered (class_a -> class_b); impact text is operator-facing.
INSERT INTO chain_rules (class_a, class_b, impact, requires) VALUES
  ('ssrf', 'exposure', 'SSRF reaches internal metadata/service endpoints exposed by info-leak → credential or config theft', '["ssrf_confirmed","exposure_confirmed"]'),
  ('ssrf', 'idor', 'SSRF pivots into internal API honoring no authz → cross-tenant object access', '["ssrf_confirmed","idor_confirmed"]'),
  ('open_redirect', 'auth_bypass', 'Open redirect chains into OAuth/code-flow or SSO callback → token/session theft', '["open_redirect_confirmed","auth_bypass_confirmed"]'),
  ('xss', 'auth_bypass', 'Stored/reflected XSS + weak session/auth → account takeover', '["xss_confirmed","auth_bypass_confirmed"]'),
  ('xss', 'csrf', 'XSS bypasses CSRF token requirements → forced actions under victim session', '["xss_confirmed","csrf_confirmed"]'),
  ('exposure', 'idor', 'Info-leak (users/ids/structure) + IDOR → mass PII enumeration', '["exposure_confirmed","idor_confirmed"]'),
  ('exposure', 'auth_bypass', 'Exposed admin/debug surface + missing auth → unauthenticated admin access', '["exposure_confirmed","auth_bypass_confirmed"]'),
  ('lfi', 'exposure', 'LFI reads config/source → secrets enabling further exposure exploitation', '["lfi_confirmed","exposure_confirmed"]'),
  ('sqli', 'auth_bypass', 'SQLi extracts credential material → auth bypass at scale', '["sqli_confirmed","auth_bypass_confirmed"]'),
  ('cmdi', 'exposure', 'RCE + exposed internal services → full infrastructure pivot', '["cmdi_confirmed","exposure_confirmed"]'),
  ('xxe', 'exposure', 'XXE file-read + exposed secrets → lateral credential access', '["xxe_confirmed","exposure_confirmed"]'),
  ('ssti', 'auth_bypass', 'SSTI → template-context secret access → auth material', '["ssti_confirmed","auth_bypass_confirmed"]'),
  ('crlf', 'open_redirect', 'CRLF header injection + open redirect → cache/user redirect abuse', '["crlf_confirmed","open_redirect_confirmed"]'),
  ('hpp', 'auth_bypass', 'HTTP parameter pollution smuggles privileged params past authz checks', '["hpp_confirmed","auth_bypass_confirmed"]'),
  ('cache_poison', 'xss', 'Cache poisoning delivers XSS to all victims of a shared endpoint', '["cache_poison_confirmed","xss_confirmed"]'),
  ('subdomain_takeover', 'exposure', 'Dangling-subdomain takeover + exposed content host → phishing/malware staging', '["subdomain_takeover_confirmed","exposure_confirmed"]'),
  ('graphql', 'idor', 'GraphQL introspection/field abuse + missing object authz → mass data read', '["graphql_confirmed","idor_confirmed"]'),
  ('deserialization', 'auth_bypass', 'Insecure deserialization → session/object forgery → auth bypass', '["deserialization_confirmed","auth_bypass_confirmed"]'),
  ('prototype_pollution', 'auth_bypass', 'JS prototype pollution → client-side authz bypass', '["prototype_pollution_confirmed","auth_bypass_confirmed"]')
ON CONFLICT DO NOTHING;
