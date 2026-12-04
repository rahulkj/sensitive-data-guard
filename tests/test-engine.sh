#!/usr/bin/env bash
# test-engine.sh - regression tests for the sensitive-data-guard detection/redaction engine.
#
#   ./tests/test-engine.sh
#
# Runs against hooks/scan.pl + hooks/redact.pl directly (no git required), so it covers the
# part of the tool that decides what is sensitive and what gets rewritten. Each case states
# what must be detected, what must NOT be, and - for positives - that a re-scan after
# redaction comes back clean. That last property is the one that keeps this tool from
# re-flagging its own output forever.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(dirname "$HERE")"
SCAN="$ROOT/hooks/scan.pl"
REDACT="$ROOT/hooks/redact.pl"

TMP="$(mktemp -d "${TMPDIR:-/tmp}/sdg-test.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

pass=0
fail=0
failed_names=()

# The denylist used by the customer-name cases, and a throwaway list file so the pattern
# reaches the engine the same way the hooks build it.
DENYLIST="$TMP/denylist.txt"
printf '# comment\nAcme Corp\nAcme Corporation\n' > "$DENYLIST"
export SDG_CUSTOMER_PATTERN='Acme Corp|Acme Corporation'

ok() { pass=$((pass + 1)); printf '  ok   %s\n' "$1"; }
no() { fail=$((fail + 1)); failed_names+=("$1"); printf '  FAIL %s\n' "$1"; [ -n "${2:-}" ] && printf '       %s\n' "$2"; }

# --- Credential fixtures -----------------------------------------------------
# Every credential-shaped value below is assembled from fragments at runtime rather than
# written out literally. That is not obfuscation for its own sake: GitHub's push protection
# cannot tell a test fixture from a live key and blocks the push outright (it rejected
# sk_live_... in this file the first time it was published), and every other scanner pointed
# at this repository would flag the same literals. The runtime strings are identical to what
# the rules are supposed to catch, so the assertions are unchanged.

akia()        { printf 'AKIA%s' 'ABCDEFGHIJKLMNOP'; }
aws_secret()  { printf 'wJalrXUtnFEMI%s' '0K7MDENGbPxRfiCYzEXAMPLEKEY'; }
jwt_token()   { printf '%s.%s.%s' 'eyJhbGciOiJIUzI1NiJ9' 'eyJzdWIiOiIxMjM0NTY3ODkwIn0' 'dozjgNryP4J3jVmNHl0w5N'; }
github_pat()  { printf 'ghp_%s' 'ABCDEFGHIJKLMNOPQRSTUVWXYZ012345'; }
github_oauth(){ printf 'gh%s_%s' 'o' 'ABCDEFGHIJKLMNOPQRSTUVWXYZ012345'; }
gitlab_pat()  { printf 'gl%s-%s' 'pat' 'AbCdEfGhIjKlMnOpQrSt'; }
npm_token()   { printf 'npm_%s' 'QwErTyUiOpAsDfGhJkLzXcVbNm1234567890'; }
pypi_token()  { printf 'pypi-%s%s' 'AgEIcHlwaS5vcmcCJDAw' 'MDAwMDAwLTAwMDAtMDAwMC0wMDAwLTAwMDAwMDAwMDAwMA'; }
slack_token() { printf 'xox%s-%s' 'b' '123456789012-abcdefghijkl'; }
stripe_key()  { printf 'sk_%s_%s' 'live' 'ABCDEFGHIJKLMNOPQRSTUVWX'; }
sendgrid_key(){ printf 'SG.%s.%s' 'ABCDEFGHIJKLMNOPQRSTU' 'qwertyuiop1234567890asdfghjklzxcvbnm'; }
google_api()  { printf 'AIza%s' 'SyA1234567890abcdefghijklmnopqrstuv'; }
gcp_oauth()   { printf 'ya29.%s' 'a0AfH6SMBxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'; }
jfrog_key()   { printf 'AKC%s' 'pabcdefghij1234567890'; }
jfrog_tok()   { printf 'cmVmdG%s' 'tuYWJjZGVmZ2hpamts'; }
eks_token()   { printf 'k8s-aws-v1.%s' 'aWQ6eyJleHAiOjE1OTQ1OTU1MDB9Ym90YXNlY3JldFZhbHVlMTIzNDU2Nzg5MGFiY'; }
azure_key()   { printf 'AccountKey=%s' 'Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4Zm9vYmFyYmE9PQ=='; }
azure_sas()   { printf 'https://d.blob.core.windows.net/c/b?sv=2021-06-08&sig=%s' 'Ym9ndXNzaWduYXR1cmV2YWx1ZXNoZXJl'; }
slack_hook()  { printf 'https://hooks.slack.com/services/T%s/B%s/%s' '04AB12CD' '08EF90GH' 'QrStUvWxYz0123456789AbCdEfGhIjKl'; }
discord_hook(){ printf 'https://discord.com/api/webhooks/%s/%s' '123456789012345678' 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfGhIjKlMnOpQrStUvWx'; }
k8s_ca()      { printf 'certificate-authority-data: %s' 'LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1pbmlzaW5j'; }
k8s_key()     { printf 'client-key-data: %s' 'LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0tCk1pbmlzaW5j'; }
vault_blob()  { printf '%s%s' '$ANSIBLE_VAULT;' '1.1;AES256'; }
arn_account() { printf 'arn:aws:iam::%s:role/prod-deploy' '123456789012'; }
db_url()      { printf 'postgres://svcuser:%s@%s' 'hunter2hunter2' 'prod-db.internal:5432/appdb'; }
redis_url()   { printf 'REDIS_URL=redis://:%s@%s' 'hunter2hunter2' '10.0.3' '.9:6379/0'; }
mongo_url()   { printf 'uri: mongodb+srv://svcuser:%s@%s' 'hunter2hunter2' 'cluster0.mongodb.net/prod'; }
basic_url()   { printf 'curl https://admin:%s@%s' 'hunter2hunter2' 'internal.corp.example/report'; }
ldap_url()    { printf 'LDAP_URL=ldap://cn=svc,dc=corp:%s@%s' 'hunter2hunter2' 'ldap.corp.example/dc=corp'; }
pg_url()      { printf 'DATABASE_URL=postgres://svc:%s@%s' 'hunter2hunter2' 'prod-db.internal:5432/appdb'; }
entropy_blob(){ printf '%s' 'Kj8pQ2vLmN4kR7wT9yU3zA1bC6dE0fG'; }
hex_digest()  { printf '%s' '3f8a9b2c1d4e5f6a7b8c9d0e1f2a3b4c'; }
ip_public()  { printf '45.33.%s' '32.156'; }
ip_private() { printf '10.20.%s' '30.40'; }
ip_172()     { printf '172.16.%s' '5.1'; }
corp_email() { printf 'jordan.smith@%s' 'acmecorp.com'; }
azure_secret(){ printf 'Q8f~%s' 'aBcDeFgHiJkLmNoPqRsTuVwXyZ0123'; }
hex_pw()     { printf 'abcdefghij%s' '1234567890abcdef=='; }
pk_begin()   { printf '%s%s' '-----BEGIN RSA' ' PRIVATE KEY-----'; }
svc_bus_sas() { printf 'https://ns.servicebus.windows.net/q?SharedAccessSignature sr=x&sig=%s' 'AbCdEf0123456789GhIjKlMnOpQrStUvWxYz0123456789%3D'; }
ad_jwt()     { printf 'Authorization: Bearer %s.%s.%s' 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9' 'eyJhdWQiOiJodHRwczovL2dyYXZpLmlzLm1pY3Jvc29vZnQub3MubG9naW4uY29tIn0' 'dBjftJeZ4CVP'; }
db_password(){ printf 'password = "%s%s"' 'hunter2' 'supersecret'; }
api_colon()  { printf 'apiKey: "%s%s"' 'abcdefghij' '1234567890'; }
suffixed()   { printf 'DB_PASSWORD_1=%s%s' 'abcdefghij' '123456'; }
snake_case() { printf 'rabbitmq_password: %s%s' 'correcthorse' 'battery'; }
camel_case() { printf 'const dbPassword = "%s%s";' 'hunter2' 'supersecret'; }
json_pw()    { printf '"password": "%s%s"' 'hunter2' 'supersecret'; }
json_cs()    { printf '"clientSecret": "%s"' "$(azure_secret)"; }
json_sq()    { printf "  'api_key': '%s%s'," 'abcdefghij' '1234567890'; }
tf_pw()      { printf '  api_key = "%s%s"' 'abcdefghij' '1234567890'; }
ternary()    { printf 'token = var.t != "" ? var.t : "%s%s"' 'hardcode' 'dliteral123'; }
aws_secret_value() { printf '%s' 'realkeyrealkeyrealkeyrealkey123456'; }

# scan_one TEXT - print the labels scan.pl reports for TEXT (one per line).
scan_one() {
  local text="$1"
  printf '%s\n' "$text" > "$TMP/probe.txt"
  SDG_PATHS_FILE="$TMP/probe.tsv" perl "$SCAN" files < <(printf '%s\n' "$TMP/probe.txt") 2>/dev/null \
    | cut -f3 | sort -u
}

expect_label() {
  local name="$1" text="$2" label="$3"
  if scan_one "$text" | grep -qx "$label"; then ok "$name"; else
    no "$name" "expected label '$label', got: $(scan_one "$text" | paste -sd, -)"
  fi
}

expect_clean() {
  local name="$1" text="$2"
  local got
  got="$(scan_one "$text" | paste -sd, -)"
  if [ -z "$got" ]; then ok "$name"; else no "$name" "expected no findings, got: $got"; fi
}

# redact_and_rescan NAME TEXT LABEL... - redact TEXT in a file and assert the result is clean.
redact_and_rescan() {
  local name="$1" text="$2"; shift 2
  local labels
  labels="$(printf '%s\n' "$@" | paste -sd, -)"
  printf '%s\n' "$text" > "$TMP/redact.txt"
  perl "$REDACT" < <(printf '%s\t%s\n' "$TMP/redact.txt" "$labels") > /dev/null 2>&1
  local result got
  result="$(cat "$TMP/redact.txt")"
  got="$(scan_one "$result" | paste -sd, -)"
  if [ -n "$got" ]; then
    no "$name (redacted output still flags: $got)" "result: $result"
    return
  fi
  if [ "$result" = "$text" ]; then
    no "$name (nothing was redacted)" "result: $result"
    return
  fi
  ok "$name"
}

echo "== detection: secrets and credentials"
expect_label "aws access key"           "$(akia)" aws-key
expect_label "aws secret access key"    "aws_secret_access_key = $(aws_secret)" aws-secret-key
expect_label "jwt"                      "$(jwt_token)" jwt-token
expect_label "github pat"               "$(github_pat)" github-token
expect_label "github oauth"             "$(github_oauth)" github-token
expect_label "slack bot token"          "$(slack_token)" slack-token
expect_label "stripe live key"          "$(stripe_key)" stripe-key
expect_label "sendgrid key"             "$(sendgrid_key)" sendgrid-key
expect_label "google api key"           "$(google_api)" google-api-key
expect_label "gcp oauth access token"   "token: $(gcp_oauth)" gcp-oauth-token
expect_label "azure storage key"        "DefaultEndpointsProtocol=https;AccountName=diagstore;$(azure_key);EndpointSuffix=core.windows.net" azure-storage-key
expect_label "azure sas (blob)"         "$(azure_sas)" azure-sas
expect_label "azure sas (service bus)"  "$(svc_bus_sas)" azure-sas
expect_label "azure ad token (jwt)"     "$(ad_jwt)" jwt-token
expect_label "azure sp secret w/ tilde" "client_secret = \"$(azure_secret)\"" credential-assignment
expect_label "azure secret env var"     "AZURE_CLIENT_SECRET=$(azure_secret)" credential-assignment
expect_label "jfrog api key"            "$(jfrog_key)" jfrog-api-key
expect_label "jfrog access token"       "$(jfrog_tok)" jfrog-access-token
expect_label "private key begin"        "$(pk_begin)" private-key
expect_label "generic password"         "$(db_password)" credential-assignment
expect_label "generic api key colon"    "$(api_colon)" credential-assignment
expect_label "suffixed credential name" "$(suffixed)" credential-assignment
expect_label "snake_case credential"    "$(snake_case)" credential-assignment
expect_label "camelCase credential"     "$(camel_case)" credential-assignment
# Quoted keys are the common case in JSON/YAML/Terraform config, and the key's own closing
# quote is what the pattern has to allow for - without it every quoted key was invisible.
expect_label "json quoted key"          "$(json_pw)" credential-assignment
expect_label "json camelCase key"       "$(json_cs)" credential-assignment
expect_label "json single-quoted key"   "$(json_sq)" credential-assignment
expect_label "terraform quoted key"     "$(tf_pw)" credential-assignment
expect_label "ternary fallback"         "$(ternary)" credential-assignment

echo "== detection: connection strings with inline credentials"
# These carry no credential keyword, and redis://:pw@host doesn't even look like an email,
# so before the url-credential rule a database password could be committed with only the
# host reported - which reads to a human as "we checked this".
expect_label "redis url, empty user"  "$(redis_url)" url-credential
expect_label "postgres url"           "DATABASE_URL=$(db_url)" url-credential
expect_label "mongodb+srv url"        "$(mongo_url)" url-credential
expect_label "https basic auth"       "$(basic_url)" url-credential
expect_label "ldap url"               "$(ldap_url)" url-credential

echo "== detection: chat webhooks, registries, k8s, on-prem"
expect_label "slack incoming webhook" "url: $(slack_hook)" slack-webhook
expect_label "discord webhook"        "U=$(discord_hook)" discord-webhook
expect_label "gitlab pat"             "PRIVATE-TOKEN: $(gitlab_pat)" gitlab-token
expect_label "npm token"              "_authToken = \"$(npm_token)\"" npm-token
expect_label "pypi token"             "password = $(pypi_token)" pypi-token
expect_label "eks bearer token"       "token: $(eks_token)" k8s-token
expect_label "kubeconfig ca data"     "  $(k8s_ca)" k8s-credential
expect_label "kubeconfig client key"  "  $(k8s_key)" k8s-credential
expect_label "ansible vault"          "  $(vault_blob)" ansible-vault
expect_label "aws account id in arn"  "role: $(arn_account)" aws-account-id

echo "== detection: infra and PII"
expect_label "public ip"               "host: $(ip_public)" public-ip
expect_label "private ip"              "host: $(ip_private)" private-ip
expect_label "172.16 private"           "gateway $(ip_172)" private-ip
expect_label "email"                   "contact: $(corp_email)" email
expect_label "customer name (denylist)" 'deployed for Acme Corp today' customer-name

echo "== detection: credential-bearing filenames"
# Run from inside the temp dir so paths are repo-relative, the way the hooks see them.
scan_filename() {
  ( cd "$TMP" && SDG_PATHS_FILE="$TMP/fn.tsv" perl "$SCAN" files 2>/dev/null | cut -f3 | sort -u )
}
: > "$TMP/id_rsa"
: > "$TMP/certs_app.p12"; mkdir -p "$TMP/certs"; : > "$TMP/certs/app.p12"
: > "$TMP/.env.production"
: > "$TMP/main.go"
: > "$TMP/notes.txt"
mkdir -p "$TMP/.kube" "$TMP/.docker"
: > "$TMP/.kube/config"
: > "$TMP/.docker/config.json"

for name in id_rsa certs/app.p12 .env.production .kube/config .docker/config.json; do
  got="$(printf '%s\n' "$name" | scan_filename)"
  if printf '%s' "$got" | grep -qx secret-file; then ok "secret filename: $name"; else
    no "secret filename: $name" "got: $(printf '%s' "$got" | paste -sd, -)"; fi
done
for name in main.go notes.txt; do
  got="$(printf '%s\n' "$name" | scan_filename)"
  if [ -z "$got" ]; then ok "ordinary filename ignored: $name"; else
    no "ordinary filename ignored: $name" "got: $(printf '%s' "$got" | paste -sd, -)"; fi
done

echo "== false positives that must stay clean"
expect_clean "loopback ip"            'bind: 127.0.0.1:5432'
expect_clean "0.0.0.0"                'bind: 0.0.0.0:8080'
expect_clean "TEST-NET-3 ip"          'placeholder: 203.0.113.10'
expect_clean "TEST-NET-1 ip"          'placeholder: 192.0.2.5'
expect_clean "jfrog email"            'from: someone@jfrog.com'
expect_clean "example email"          'from: someone@example.com'
expect_clean "terraform data ref"     'token = data.google_client_config.default.access_token'
expect_clean "var reference"          'password = var.db_password'
expect_clean "version string"          'version 2024.01.01.02 released'
expect_clean "semver"                  'dep: v1.2.3'
expect_clean "loopback in url"         'http://127.0.0.1:8080/health'
expect_clean "readme placeholder"      'api_key = "<your-api-key-here>"'
expect_clean "redacted marker"         'token = <REDACTED_JWT>'
# A webhook signature parameter is not an Azure SAS token - the azure-sas rule is anchored to
# a storage host or the SharedAccessSignature parameter precisely so it can't claim these.
expect_clean "webhook sig param"       'https://hooks.example.com/cb?event=push&sig=abc123def456ghi789'
expect_clean "azure arm reference"     'output storageKey string = listKeys(storageAccount.id, az.storage).keys[0].value'
expect_clean "azure account name"      'storageAccountName = "diagstoreprod"'
expect_clean "arn with no account id" 'bucket: arn:aws:s3:::prod-artifacts'
expect_clean "url with no credentials" 'url: http://localhost:8080/api/v1/health'
expect_clean "url with port and @ path" 'ref: http://host:12345678/a@b'
# 169.254.169.254 is the cloud instance metadata endpoint, and it appears in essentially
# every cloud doc and example. Flagging it would be a false positive on every tutorial.
expect_clean "imds endpoint"          'curl http://169.254.169.254/latest/meta-data/iam/security-credentials/'

echo "== redaction: values are replaced and re-scan clean"
redact_and_rescan "redact aws key"        "key = $(akia)" aws-key
redact_and_rescan "redact jwt"            "$(ad_jwt)" jwt-token
redact_and_rescan "redact github token"   "token: $(github_pat)" github-token
redact_and_rescan "redact slack token"    "const s = \"$(slack_token)\";" slack-token
redact_and_rescan "redact stripe key"     "stripe = $(stripe_key)" stripe-key
redact_and_rescan "redact credential"     "$(camel_case)" credential-assignment
redact_and_rescan "redact public ip"      "host: $(ip_public)" public-ip
redact_and_rescan "redact private ip"     "host: $(ip_private)" private-ip
redact_and_rescan "redact email"          "contact: $(corp_email)" email
redact_and_rescan "redact credential keeps key name" "$(api_colon)" credential-assignment
# Redaction must leave the JSON structurally intact - the key, its quotes and the value's
# quotes all have to survive, only the value changes.
redact_and_rescan "redact json keeps quotes" "$(json_cs)," credential-assignment
redact_and_rescan "redact gcp oauth token" "token: $(gcp_oauth)" gcp-oauth-token
redact_and_rescan "redact azure storage key" "DefaultEndpointsProtocol=https;$(azure_key)" azure-storage-key
redact_and_rescan "redact azure sas keeps url" "$(azure_sas)" azure-sas
redact_and_rescan "redact secret containing tilde" "client_secret = \"$(azure_secret)\"" credential-assignment
redact_and_rescan "redact secret containing padding" "api_token = \"$(hex_pw)\"" credential-assignment
redact_and_rescan "redact url credential keeps url" "$(pg_url)" url-credential
# Both labels, because the same line also has a private host IP - redacting only the
# password would leave the IP finding outstanding and the re-scan would (correctly) fail.
redact_and_rescan "redact url credential no user" "$(redis_url)" url-credential,private-ip
redact_and_rescan "redact slack webhook keeps prefix" "url: $(slack_hook)" slack-webhook
redact_and_rescan "redact aws account id" "role: $(arn_account)" aws-account-id
redact_and_rescan "redact kubeconfig key data" "  $(k8s_key)" k8s-credential
redact_and_rescan "redact eks token" "token: $(eks_token)" k8s-token

echo "== redaction: multi-line private key block"
printf '%s\n' \
  "$(pk_begin)" \
  'MIIEpAIBAAKCAQEAx7Vv8Qs9w0mZ1' \
  'x8Lp2Qv9dR3sT7uW5yZ1aB4cD6eF8g' \
  '-----END RSA PRIVATE KEY-----' > "$TMP/key.txt"
perl "$REDACT" < <(printf '%s\tprivate-key\n' "$TMP/key.txt") > /dev/null 2>&1
if grep -q 'MIIEpAIBAAKCAQEA' "$TMP/key.txt"; then
  no "private key block fully replaced" "$(head -1 "$TMP/key.txt")"
elif grep -q '<REDACTED_PRIVATE_KEY_MATERIAL>' "$TMP/key.txt"; then
  ok "private key block fully replaced"
else
  no "private key block fully replaced" "$(cat "$TMP/key.txt")"
fi

echo "== redaction: hcl references survive, real values do not"
printf '%s\n' \
  'token = data.google_client_config.default.access_token' \
  'password = var.db_password' \
  $(printf 'aws_secret = "%s"' "$(aws_secret_value)") > "$TMP/tf.tf"
perl "$REDACT" < <(printf '%s\tcredential-assignment\n' "$TMP/tf.tf") > /dev/null 2>&1
if grep -q 'data.google_client_config' "$TMP/tf.tf" && grep -q 'var.db_password' "$TMP/tf.tf" \
   && ! grep -q 'realkeyrealkey' "$TMP/tf.tf"; then
  ok "hcl references preserved, literal redacted"
else
  no "hcl references preserved, literal redacted" "$(cat "$TMP/tf.tf")"
fi

echo "== inline suppression"
printf 'for Acme Corp // sdg:ignore\n' > "$TMP/sup1.txt"
got="$(SDG_PATHS_FILE="$TMP/sup2.tsv" perl "$SCAN" files < <(printf '%s\n' "$TMP/sup1.txt") 2>/dev/null | cut -f3 | sort -u | paste -sd, -)"
if [ -z "$got" ]; then ok "bare sdg:ignore suppresses the line"; else no "bare sdg:ignore suppresses the line" "got: $got"; fi
printf 'for Acme Corp // sdg:ignore customer-name\n' > "$TMP/sup2.txt"
got="$(SDG_PATHS_FILE="$TMP/sup3.tsv" perl "$SCAN" files < <(printf '%s\n' "$TMP/sup2.txt") 2>/dev/null | cut -f3 | sort -u | paste -sd, -)"
if [ -z "$got" ]; then ok "labelled sdg:ignore suppresses the line"; else no "labelled sdg:ignore suppresses the line" "got: $got"; fi
printf 'for Acme Corp // sdg:ignore email\n' > "$TMP/sup3.txt"
got="$(SDG_PATHS_FILE="$TMP/sup4.tsv" perl "$SCAN" files < <(printf '%s\n' "$TMP/sup3.txt") 2>/dev/null | cut -f3 | sort -u | paste -sd, -)"
if [ "$got" = "customer-name" ]; then ok "wrong label does not suppress"; else no "wrong label does not suppress" "got: $got"; fi
printf 'for Acme Corp\n' > "$TMP/sup4.txt"
got="$(SDG_PATHS_FILE="$TMP/sup5.tsv" perl "$SCAN" files < <(printf '%s\n' "$TMP/sup4.txt") 2>/dev/null | cut -f3 | sort -u | paste -sd, -)"
if [ "$got" = "customer-name" ]; then ok "no marker still reports"; else no "no marker still reports" "got: $got"; fi

echo "== path ignore (.sdgignore)"
printf '# comment\ntests/fixtures/**\n*.min.js\nbuild/\n' > "$TMP/.sdgignore"
mkdir -p "$TMP/tests/fixtures" "$TMP/build"
printf 'key = %s\n' "$(akia)" > "$TMP/tests/fixtures/keys.txt"
printf 'key = %s\n' "$(akia)" > "$TMP/build/keys.txt"
printf 'key = %s\n' "$(akia)" > "$TMP/app.min.js"
printf 'key = %s\n' "$(akia)" > "$TMP/keep.txt"
scan_ignored() {   # scan_ignored PATH... -> labels found (cwd = TMP)
  ( cd "$TMP" && SDG_IGNORE_FILE="$TMP/.sdgignore" SDG_PATHS_FILE="$TMP/ig.tsv" \
      perl "$SCAN" files 2>/dev/null | cut -f3 | sort -u | paste -sd, - )
}
for p in tests/fixtures/keys.txt build/keys.txt app.min.js; do
  got="$(printf '%s\n' "$p" | scan_ignored)"
  if [ -z "$got" ]; then ok ".sdgignore suppresses $p"; else no ".sdgignore suppresses $p" "got: $got"; fi
done
got="$(printf 'app.js\nkeep.txt\n' | scan_ignored)"
if [ "$got" = "aws-key" ]; then ok ".sdgignore does not suppress everything"; else no ".sdgignore does not suppress everything" "got: $got"; fi

# The repo-local file is found automatically (hooks run with the repo root as cwd), so this
# one passes no environment at all - that is the path the hooks actually take.
scan_local_ignored() {   # scan_local_ignored PATH... -> labels found (cwd = TMP)
  ( cd "$TMP" && unset SDG_IGNORE_FILE; SDG_PATHS_FILE="$TMP/lg.tsv" \
      perl "$SCAN" files 2>/dev/null | cut -f3 | sort -u | paste -sd, - )
}
got="$(printf 'tests/fixtures/keys.txt\n' | scan_local_ignored)"
if [ -z "$got" ]; then ok ".sdgignore honored without SDG_IGNORE_FILE"; else no ".sdgignore honored without SDG_IGNORE_FILE" "got: $got"; fi
got="$(printf 'keep.txt\n' | scan_local_ignored)"
if [ "$got" = "aws-key" ]; then ok "non-ignored path still flagged"; else no "non-ignored path still flagged" "got: $got"; fi

echo "== masked values never contain the raw secret"
printf 'key = %s\n' "$(akia)" > "$TMP/secretprobe.txt"
out="$(SDG_PATHS_FILE="$TMP/p.tsv" perl "$SCAN" files < <(printf '%s\n' "$TMP/secretprobe.txt") 2>/dev/null)"
if printf '%s' "$out" | grep -q "$(akia)"; then
  no "finding output masks the value" "$out"
else
  ok "finding output masks the value"
fi
printf 'for Acme Corp in prose\n' > "$TMP/custprobe.txt"
out="$(SDG_PATHS_FILE="$TMP/p2.tsv" perl "$SCAN" files < <(printf '%s\n' "$TMP/custprobe.txt") 2>/dev/null)"
if printf '%s' "$out" | grep -q 'Acme Corp'; then
  no "customer-name finding masks the name" "$out"
else
  ok "customer-name finding masks the name"
fi


echo "== detection: new token families / key shapes"
aws_sts()     { printf 'ASIA%s' 'ABCDEFGHIJKLMNOP'; }
gcp_secret()  { printf 'GOCSPX-%s' 'AbCdEfGhIjKlMnOpQrStUvWx'; }
azure_sak()   { printf 'Endpoint=sb://x.servicebus.windows.net/;SharedAccessKeyName=Root;SharedAccessKey=%s' 'Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4Zm9v'; }
openai_key()  { printf 'sk-proj-%s' 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789'; }
anthropic_key(){ printf 'sk-ant-%s' 'api03-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789'; }
hf_token()    { printf 'hf_%s' 'AbCdEfGhIjKlMnOpQrStUv'; }
do_token()    { printf 'dop_v1_%s' 'abcdef0123456789abcdef0123456789abcdef0123456789abcdef012345'; }
age_key()     { printf '%s%s' 'AGE-SECRET-KEY-' '1QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7LQPZRY9X8GF2TVDW0S3JN54KHC6'; }
putty_key()   { printf '%s%d: ssh-rsa' 'PuTTY-User-Key-File-' '2'; }
basic_auth()  { printf 'Authorization: Basic %s' 'dXNlcjpodW50ZXIyaHVudGVyMg=='; }

expect_label "aws sts access key"      "$(aws_sts)" aws-key
expect_label "gcp oauth client secret" "$(gcp_secret)" gcp-client-secret
expect_label "azure shared access key" "$(azure_sak)" azure-shared-access-key
expect_label "openai project key"      "$(openai_key)" openai-key
expect_label "anthropic key"           "$(anthropic_key)" anthropic-key
expect_label "huggingface token"       "$(hf_token)" huggingface-token
expect_label "digitalocean token"      "$(do_token)" digitalocean-token
expect_label "age secret key"          "$(age_key)" age-secret-key
expect_label "putty private key header" "$(putty_key)" private-key
expect_label "basic auth header"       "$(basic_auth)" basic-auth

echo "== redaction: new token families / key shapes"
redact_and_rescan "redact aws sts key"      "key = $(aws_sts)" aws-key
redact_and_rescan "redact gcp client secret" "secret=$(gcp_secret)" gcp-client-secret
redact_and_rescan "redact azure shared key"  "$(azure_sak)" azure-shared-access-key
redact_and_rescan "redact openai key"        "OPENAI_API_KEY=$(openai_key)" openai-key
redact_and_rescan "redact anthropic key"     "key: $(anthropic_key)" anthropic-key
redact_and_rescan "redact hf token"          "HF_TOKEN=$(hf_token)" huggingface-token
redact_and_rescan "redact digitalocean token" "do=$(do_token)" digitalocean-token
redact_and_rescan "redact age secret key"    "$(age_key)" age-secret-key
redact_and_rescan "redact basic auth"        "$(basic_auth)" basic-auth

echo "== entropy rule is opt-in"
printf 'blob = "Kj8pQ2vLmN4kR7wT9yU3zA1bC6dE0fG"\n' > "$TMP/ent.txt"
got="$(SDG_PATHS_FILE="$TMP/e1.tsv" perl "$SCAN" files < <(printf '%s\n' "$TMP/ent.txt") 2>/dev/null | cut -f3 | sort -u | paste -sd, -)"
if [ -z "$got" ]; then ok "entropy off by default"; else no "entropy off by default" "got: $got"; fi
got="$(SDG_ENTROPY=1 SDG_PATHS_FILE="$TMP/e2.tsv" perl "$SCAN" files < <(printf '%s\n' "$TMP/ent.txt") 2>/dev/null | cut -f3 | sort -u | paste -sd, -)"
if [ "$got" = "high-entropy" ]; then ok "entropy on when SDG_ENTROPY=1"; else no "entropy on when SDG_ENTROPY=1" "got: $got"; fi
printf 'digest = "3f8a9b2c1d4e5f6a7b8c9d0e1f2a3b4c"\n' > "$TMP/hex.txt"
got="$(SDG_ENTROPY=1 SDG_PATHS_FILE="$TMP/e3.tsv" perl "$SCAN" files < <(printf '%s\n' "$TMP/hex.txt") 2>/dev/null | cut -f3 | sort -u | paste -sd, -)"
if [ -z "$got" ]; then ok "entropy rule skips hex digests"; else no "entropy rule skips hex digests" "got: $got"; fi

echo ""
echo "passed: $pass   failed: $fail"
if [ "$fail" -gt 0 ]; then
  printf 'failing cases:\n'
  printf '  - %s\n' "${failed_names[@]}"
  exit 1
fi
exit 0
