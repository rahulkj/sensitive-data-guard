#!/usr/bin/env perl
#
# scan.pl - sensitive-data-guard detection engine.
#
# One process does all the sensitive-data matching, so the git hooks that call it
# (pre-commit, pre-push, post-commit, prepare-commit-msg, sdg-scan) scan a whole
# diff without forking a handful of grep/sed/cut processes per added line.
#
# Usage:
#   scan.pl scan            < diff.txt  -> findings TSV on stdout, file table on
#                                      $SDG_PATHS_FILE (idx <TAB> path)
#   scan.pl split N BYTES   < diff.txt  -> N normalized chunk files under
#                                      $SDG_WORK_DIR + the file table, for
#                                      running `detect` in parallel
#   scan.pl detect          < chunk     -> findings TSV on stdout
#   scan.pl names           < list      -> findings for credential-bearing
#                                      filenames, which no content diff can catch
#   scan.pl files < list    (path per line, or idx<TAB>path) -> findings TSV
#
# diff.txt is `git diff -U0` output (or `git log -p -U0 --full-diff` for history).
#
# Finding TSV - one row per flagged line+category. Never contains a raw matched value.
# Fixed nine-column schema, so every mode and every consumer agrees on the layout:
#   <file-index> <TAB> <line> <TAB> <label> <TAB> <key> <TAB> <masked> <TAB> <count>
#   <TAB> <commit> <TAB> <blob> <TAB> <versions>
# line 0 means "the filename itself"; commit is "-" unless the finding was attributed to
# commits; blob is "-" outside a whole-repo scan; versions is how many distinct blob
# revisions the same finding appeared in (always 1 outside a whole-repo scan).
# Empty fields are written as "-" rather than left blank: the shell reads this with IFS=tab
# and tab is whitespace to bash, so a blank field would collapse and shift every column.
#
# Env:
#   SDG_CUSTOMER_PATTERN  case-insensitive alternation built from the customer denylist
#   SDG_PATHS_FILE        file table path (written by scan/split/files, extended by
#                         names, read by names)
#   SDG_WORK_DIR          directory for chunk files (split mode)
#   SDG_IGNORE_FILE       machine-wide path-glob ignore file (default: ~/.claude/sensitive-data-guard-ignore)
#   SDG_LOCAL_IGNORE_FILE repo-local ignore file (default: .sdgignore in the current directory)
#   SDG_ENTROPY           1 to also flag long high-entropy strings (off by default: it
#                         catches unknown-format secrets at the cost of false positives)

use strict;
use warnings;

my $mode = shift(@ARGV);
$mode = 'scan' unless defined $mode;

# --- Detection rules ---------------------------------------------------------
# Mirrors the rules documented in skill/SKILL.md and README.md. @LABELS order is the
# order findings are reported in, so output is stable and easy to diff.

my @LABELS = qw(
  secret-file
  private-key
  aws-key
  aws-secret-key
  aws-account-id
  jwt-token
  github-token
  gitlab-token
  slack-token
  slack-webhook
  discord-webhook
  stripe-key
  sendgrid-key
  npm-token
  pypi-token
  google-api-key
  gcp-oauth-token
  gcp-client-secret
  azure-storage-key
  azure-shared-access-key
  azure-sas
  openai-key
  anthropic-key
  huggingface-token
  digitalocean-token
  age-secret-key
  jfrog-api-key
  jfrog-access-token
  k8s-token
  k8s-credential
  ansible-vault
  credential-assignment
  url-credential
  basic-auth
  high-entropy
  public-ip
  private-ip
  email
  customer-name
);

# Decided by a filename, not by content. Always line 0, never auto-redacted.
my $NAME_LABEL = 'secret-file';

# Addresses that are never customer-identifying, or that are this tool's own placeholders
# (so a re-scan of a redacted file comes back clean). Link-local (169.254/16) and the
# multicast/reserved ranges are in here because 169.254.169.254 - the cloud instance
# metadata endpoint - appears in thousands of AWS/Azure/GCP docs and examples, and
# flagging it would train people to ignore the report.
my $IP_IGNORED = qr/\A(?:127\.|0\.0\.0\.0\z|169\.254\.|224\.|225\.|226\.|227\.|228\.|229\.|230\.|231\.|232\.|233\.|234\.|235\.|236\.|237\.|238\.|239\.|240\.|255\.255\.255\.255\z|203\.0\.113\.|198\.51\.100\.|192\.0\.2\.|10\.0\.0\.1\z)/;
my $IP_PRIVATE = qr/\A(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)/;
my $EMAIL_ALLOW = qr/\@(?:jfrog\.com|example\.com|test\.com|localhost|rahul\.win)\z/i;

my $CRED_KEYWORD = qr/(?:api[_-]?key|secret|token|passwd|password|access[_-]?key)/i;
# $CRED_KEYWORD carries its own /i on purpose: a qr// interpolated into a larger pattern
# does NOT inherit the outer regex's flags, so the case-insensitivity has to live here.
# The value class includes ~ and = because Azure AD client secrets routinely contain ~ and
# base64 values end with = padding; without them those secrets pass the keyword check and
# then die on the value, which is exactly the shape a real Azure secret has.
# ($CRED_KEYWORD)[A-Za-z0-9_-]* tolerates suffixed/numbered names (PASSWORD_1=,
# SECRET_KEY_2:, aws_secret_access_key) - the suffix is captured into the key name.
my $CRED_VALUE = qr/[A-Za-z0-9\/+_.=\-~]{12,}/;
# The optional quote after the key name is what makes JSON work at all: `"password":
# "…"` is the single most common secret shape in a config file, and without allowing the
# key's own closing quote every quoted key in every JSON/YAML document was invisible.
my $CRED_ASSIGN = qr{
  ($CRED_KEYWORD)[A-Za-z0-9_-]*
  ["']?
  [[:space:]]*[:=][[:space:]]*
  (["']?)($CRED_VALUE)
}xi;
my $DOTTED_REF = qr/\A[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+\z/;

# Well-known token prefixes: unambiguous, so they carry no false-positive risk and don't
# need a credential keyword nearby to be flagged.
my @PREFIXED = (
  [ 'github-token',       qr/gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}/ ],
  [ 'slack-token',        qr/xox[baprse]-[A-Za-z0-9-]{10,}/ ],
  [ 'stripe-key',         qr/sk_(?:live|test)_[A-Za-z0-9]{16,}/ ],
  [ 'sendgrid-key',       qr/SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}/ ],
  [ 'google-api-key',     qr/AIza[A-Za-z0-9_\-]{30,}/ ],
  [ 'jfrog-api-key',      qr/AKCp[a-zA-Z0-9]{10,}/ ],
  [ 'jfrog-access-token', qr/cmVmdGtu[A-Za-z0-9]{10,}/ ],
  # AKIA = long-lived access key, ASIA = temporary STS credential. Same sensitivity.
  [ 'aws-key',            qr/(?:AKIA|ASIA)[0-9A-Z]{16}/ ],
  # The 12-digit account ID inside an ARN: not a credential on its own, but it identifies
  # the customer and is how a leaked key gets attributed. The repeated region/service pair
  # matters because the real shape is arn:aws:iam::123456789012:... - note the empty region.
  [ 'aws-account-id',     qr{arn:aws[a-z\-]*:(?:[a-z0-9\-]*:)*\d{12}:} ],
  # GCP OAuth access tokens, as used by gcloud and most Google APIs. Distinctive prefix,
  # so no false-positive risk.
  [ 'gcp-oauth-token',    qr/ya29\.[A-Za-z0-9_\-]{20,}/ ],
  # Google OAuth client secret. Distinctive prefix, no false-positive risk.
  [ 'gcp-client-secret',  qr/GOCSPX-[A-Za-z0-9_\-]{20,}/ ],
  # Azure storage account keys. They appear as `AccountKey=<base64>` inside connection
  # strings (appsettings.json, docker-compose, Terraform output) with no credential keyword
  # anywhere near them, so the generic assignment rule never sees them.
  [ 'azure-storage-key',  qr/AccountKey=[A-Za-z0-9\/+]{60,}={0,2}/ ],
  # Azure Service Bus/Event Hub/IoT Hub connection-string key. Same shape/risk as
  # AccountKey, different field name - and also appears with no credential keyword nearby.
  [ 'azure-shared-access-key', qr/SharedAccessKey=[A-Za-z0-9\/+]{30,}={0,2}/ ],
  # Azure SAS signatures: a query parameter that grants access to a blob container or
  # Service Bus queue. Scoped to the shapes Azure actually emits - a storage host, or the
  # SharedAccessSignature parameter - so it can't collide with a webhook's `sig=`. The
  # separator is tolerated as & or its percent-encoded form, and the gap between the
  # parameter name and sig= may contain a space (Service Bus formats it literally).
  [ 'azure-sas',          qr{(?:core\.windows\.net|azureedge\.net)[^\n"']*?sig(?:=|%3D)[A-Za-z0-9%+/=]{20,}|SharedAccessSignature[^\n"']*?sig(?:=|%3D)[A-Za-z0-9%+/=]{20,}} ],
  # Incoming webhook URLs. A leaked Slack or Discord webhook lets anyone post as the
  # company, which is a phishing and abuse channel rather than a boring credential - and
  # they have no keyword anywhere near them.
  [ 'slack-webhook',      qr{hooks\.slack\.com/services/T[0-9A-Z]{7,}/B[0-9A-Z]{7,}/[0-9a-zA-Z]{20,}} ],
  [ 'discord-webhook',    qr{discord(?:app)?\.com/api/webhooks/[0-9]{15,}/[0-9A-Za-z_\-]{60,}} ],
  # Package/registry tokens, which are only ever caught incidentally today (by the word
  # "token" in the surrounding variable name) - not when they stand alone in a header.
  [ 'gitlab-token',       qr{gl(?:pat|dtt|dpt|soat|ft|rt)-[A-Za-z0-9_\-]{20,}} ],
  [ 'npm-token',          qr{npm_[A-Za-z0-9]{36}} ],
  [ 'pypi-token',         qr{pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}} ],
  # OpenAI API keys (project/service account forms). The legacy `sk-<48 chars>` form is
  # intentionally not matched here because it is ambiguous with other vendors; the modern
  # prefixed forms are distinctive.
  [ 'openai-key',         qr/sk-(?:proj|svcacct)-[A-Za-z0-9_\-]{20,}/ ],
  # Anthropic API keys.
  [ 'anthropic-key',      qr/sk-ant-[A-Za-z0-9_\-]{20,}/ ],
  # Hugging Face access tokens.
  [ 'huggingface-token',  qr/hf_[A-Za-z0-9]{20,}/ ],
  # DigitalOcean personal access / OAuth / refresh tokens.
  [ 'digitalocean-token', qr/do[opr]_v1_[A-Za-z0-9]{40,}/ ],
  # age encryption secret keys (the private key, not the public recipient).
  [ 'age-secret-key',     qr/AGE-SECRET-KEY-1[0-9A-Z]{58}/ ],
  # Kubernetes: the EKS bearer token, and the base64 key/cert fields of a kubeconfig that
  # has been inlined into a chart, a CI variable or a ConfigMap.
  [ 'ansible-vault',      qr/\$ANSIBLE_VAULT;\d+\.\d+;[A-Za-z0-9]+/ ],
  # Kubernetes: the EKS bearer token, and the base64 key/cert fields of a kubeconfig that
  # has been inlined into a chart, a CI variable or a ConfigMap.
  [ 'k8s-token',          qr{k8s-aws-v1\.[A-Za-z0-9+/=._\-]{40,}} ],
);

# The kubeconfig key/certificate fields. A `password:` key is handled by the generic rule,
# but these three carry no credential keyword in them at all.
my $K8S_CREDENTIAL = qr{(?:client-key-data|client-certificate-data|certificate-authority-data)[[:space:]]*[:=][[:space:]]*["']?([A-Za-z0-9\/+=]{40,})}i;

# Inline credentials in a connection string: postgres://user:pw@host, redis://:pw@host,
# mongodb+srv://..., https://user:pw@host. These carry no credential keyword, and the
# empty-username form (redis://:pw@host) doesn't even look like an email to the email rule
# - so before this existed, a database password could be committed with only the host IP
# reported, which reads as "we checked and this is fine".
# Angle brackets are excluded from the password so that the redaction placeholder can't
# match itself and re-flag the file forever - the same reason every other rule's value class
# stops at `<`.
my $URL_CREDENTIAL = qr{(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis(?:s)?|amqps?|kafka|ldap|ldaps|ftps?|https?|jdbc:[a-z0-9]+|memcached|elasticsearch):\/\/[^\s\/@:"'<>]*:([^\s\/@"'<>]{8,})@}i;

# Filenames that carry credentials in their own right. A diff of a private-key file
# frequently shows no added text lines at all (git treats it as binary), so content
# scanning alone silently passes them.
my @SECRET_NAMES = (
  qr/(?:\A|\/)(?:id_rsa|id_dsa|id_ecdsa|id_ed25519)(?:\.\w+)?\z/i,
  qr/\.(?:pem|key|pkcs12|p12|pfx|jks|keystore|truststore|ovpn|ppk|kdbx)\z/i,
  qr/(?:\A|\/)\.env(?:\.\w+)?\z/,
  qr/(?:\A|\/)\.envrc\z/,
  qr/(?:\A|\/)\.(?:netrc|npmrc|pypirc|git-credentials|htpasswd|dockercfg|pgpass)\z/i,
  qr/(?:\A|\/)my\.cnf\z/i,
  qr/(?:\A|\/)\.ssh\//,
  qr/(?:\A|\/)\.?(?:kube|oc)config\z/i,
  qr/(?:\A|\/)\.kube\/(?:config|config\.cloud)\z/i,
  qr/(?:\A|\/)\.docker\/(?:config\.json|config\.json\.bak)\z/i,
  qr/(?:\A|\/)(?:secrets?|credentials?|serviceaccount)\.(?:json|ya?ml|toml|ini|conf|properties)\z/i,
);

# Unprefixed high-entropy strings: only used when SDG_ENTROPY=1, because it is the one
# rule that trades false positives for coverage of unknown token formats.
my $ENTROPY_ON = ($ENV{SDG_ENTROPY} || '') eq '1';
my $ENTROPY_RE = qr/["']([A-Za-z0-9\/+_\-]{24,}={0,2})["']/;
# 3.5 rather than 4.0: a hex string tops out at exactly 4.0 and would otherwise be missed
# by an inclusive threshold, and real base64 tokens land well above 4.0 anyway.
my $ENTROPY_MIN = 3.5;

sub shannon {
  my ($s) = @_;
  my %n;
  $n{$_}++ for split //, $s;
  my $len = length $s;
  my $h = 0;
  for my $c (values %n) {
    my $p = $c / $len;
    $h -= $p * (log($p) / log(2));
  }
  return $h;
}

my $CUSTOMER_RE;
{
  my $pat = $ENV{SDG_CUSTOMER_PATTERN};
  if (defined $pat && length $pat) {
    # Built in the hooks with every regex metacharacter escaped; eval() anyway so a
    # hand-edited denylist can't turn into a perl syntax error mid-scan.
    my $re = eval { qr/$pat/i };
    $CUSTOMER_RE = $re if $re;
  }
}

# --- Path ignore lists -------------------------------------------------------
# Repo-local `.sdgignore` (gitignore-style globs) plus an optional machine-wide file, so a
# deliberate false positive (a test fixture full of fake keys, a vendored sample) can be
# excused narrowly instead of by turning the whole hook off with --no-verify.

sub glob_to_re {
  my ($pat) = @_;
  my $anchored = ($pat =~ s{\A/}{}) ? 1 : 0;
  my $dir_only = ($pat =~ s{/\z}{}) ? 1 : 0;
  my $re = '';
  my @chars = split //, $pat;
  for (my $i = 0; $i < @chars; $i++) {
    my $c = $chars[$i];
    if ($c eq '*') {
      if (($chars[$i + 1] // '') eq '*') {
        $i++;
        if (($chars[$i + 1] // '') eq '/') { $i++; $re .= '(?:.*/)?'; }
        else { $re .= '.*'; }
      } else { $re .= '[^/]*'; }
    } elsif ($c eq '?') { $re .= '[^/]'; }
    else { $re .= quotemeta($c); }
  }
  $re = $dir_only ? "$re(?:/.*)?" : "(?:$re)(?:/.*)?";
  return $re;
}

my $IGNORE_RES = do {
  # Repo-local first (hooks always run with the repo root as cwd), then machine-wide. Both
  # are additive: a path is ignored if either list matches it.
  my @files = grep { defined && length } (
    $ENV{SDG_LOCAL_IGNORE_FILE},
    '.sdgignore',
    $ENV{SDG_IGNORE_FILE},
    (defined $ENV{HOME} ? "$ENV{HOME}/.claude/sensitive-data-guard-ignore" : ()),
  );
  my @res;
  for my $file (@files) {
    next unless defined $file && -f $file;
    open(my $fh, '<', $file) or next;
    while (my $line = <$fh>) {
      chomp $line;
      $line =~ s/\A\s+//; $line =~ s/\s+\z//;
      next if $line eq '' || $line =~ /\A#/;
      my $re = eval { qr/\A@{[glob_to_re($line)]}\z/ };
      push @res, $re if $re;
    }
    close $fh;
  }
  \@res;
};

sub path_ignored {
  my ($path) = @_;
  return 0 unless defined $path && length $path;
  for my $re (@$IGNORE_RES) { return 1 if $path =~ $re; }
  return 0;
}

# --- Per-line state ----------------------------------------------------------
# Reused across lines (no per-line allocation): label -> count / first masked value / key.

my %HITS;
my %MASKED;
my %KEYOF;
my @HIT_ORDER;    # labels hit on this line, so emit_line never walks the full label list
my $LINE_KEY = '';    # key name at the start of the line, if any
my @SUPPRESS;        # labels suppressed inline on this line
my $SUPPRESS_ALL = 0;
my $IN_URL = 0;      # this line is a connection string carrying inline credentials
my $SUPPRESSED = 0;   # total suppressed findings, surfaced to the caller on stderr
my $COMMIT = '';      # commit SHA while scanning history, '' for a plain diff

# Blob-scan accumulator. Package scope because emit_findings() is a named sub, and these
# are per-blob-scan rather than per-line.
our (%BLOB_ROWS, @BLOB_ORDER, %BLOB_SEEN);

sub reset_line {
  %HITS = (); %MASKED = (); %KEYOF = ();
  @HIT_ORDER = ();            # labels actually hit, in first-seen order
  $LINE_KEY = ''; @SUPPRESS = (); $SUPPRESS_ALL = 0; $IN_URL = 0;
}

# Never print a matched secret: first 4 characters + asterisks, nothing else.
sub mask {
  my ($v) = @_;
  $v = '' unless defined $v;
  $v =~ s/\s+\z//;
  return substr($v, 0, 4) . '****';
}

# hit LABEL VALUE [KEY] - record a finding, keeping only the first value's masked form
# and counting further matches on the same line.
sub hit {
  my ($label, $value, $key) = @_;
  if ($SUPPRESS_ALL || grep { $_ eq $label } @SUPPRESS) { $SUPPRESSED++; return; }
  if ($HITS{$label}) { $HITS{$label}++; return; }
  $HITS{$label}   = 1;
  push @HIT_ORDER, $label;
  $MASKED{$label} = mask($value);
  $KEYOF{$label}  = (defined $key && length $key) ? $key : $LINE_KEY;
}

# hit_name PATH - a credential-bearing filename. Content scanners can't see these: a PEM
# or .jks file often produces no added text lines in the diff at all.
sub hit_name {
  my ($path) = @_;
  my $hit = 0;
  for my $re (@SECRET_NAMES) { if ($path =~ $re) { $hit = 1; last; } }
  return unless $hit;
  my $base = $path; $base =~ s{\A.*/}{};
  $HITS{$NAME_LABEL}    = 1;
  push @HIT_ORDER, $NAME_LABEL;
  $MASKED{$NAME_LABEL} = mask($base);
  $KEYOF{$NAME_LABEL}  = '';
}

sub emit_line {
  my ($idx, $lineno) = @_;
  # Iterating the labels that were actually hit, not all of them: this runs once per
  # added line of the whole diff, and an empty line must cost almost nothing.
  my $commit = length($COMMIT) ? $COMMIT : '-';
  for my $label (@HIT_ORDER) {
    my $key = length($KEYOF{$label}) ? $KEYOF{$label} : '-';
    print join("\t", $idx, $lineno, $label, $key, $MASKED{$label}, $HITS{$label},
                    $commit, '-', 1), "\n";
  }
}

sub finish { print STDERR "sdg-suppressed=$SUPPRESSED\n" if $SUPPRESSED; exit 0; }

# emit_findings IDX LINENO BLOB - collect this line's findings for the blob scan, where
# duplicates across blob versions collapse into one row with a count instead of one row
# per revision of the same file.
sub emit_findings {
  my ($idx, $lineno, $sha) = @_;
  return unless @HIT_ORDER;
  for my $label (@HIT_ORDER) {
    my $key = "$idx\t$lineno\t$label\t$MASKED{$label}";
    if ($BLOB_ROWS{$key}) { $BLOB_SEEN{$key}++; next; }
    $BLOB_ROWS{$key} = [$idx, $lineno, $label, $KEYOF{$label} || '-', $MASKED{$label}, $HITS{$label}, $sha];
    $BLOB_SEEN{$key} = 1;
    push @BLOB_ORDER, $key;
  }
}

# Cheapest possible rejection test for an ordinary line. Every rule above needs at least
# one of these tokens to be present, so a line with none of them cannot produce a finding
# and is dismissed after a single regex instead of running the full rule set. On a large
# commit this is the difference between one test per line and a dozen.
my $PREFILTER = do {
  my $alts = qr{
    -----BEGIN
    | AKIA | ASIA
    | AKCp
    | cmVmdGtu
    | eyJ
    | gh [pousr] _
    | github_pat_
    | xox [baprse] -
    | sk_ (?: live | test ) _
    | sk- (?: proj | svcacct | ant ) -
    | SG \.
    | AIza
    | ya29 \.
    | GOCSPX-
    | AccountKey = | SharedAccessKey =
    | core \. windows \. net | azureedge \. net
    | SharedAccessSignature
    | sig
    | hooks \. slack \. com | discord (?: app )? \. com
    | gl (?: pat | dtt | dpt | soat | ft | rt ) -
    | npm_ | pypi-AgEIcHlwaS5vcmc
    | hf_
    | do [opr] _v1_
    | AGE-SECRET-KEY-1
    | arn : aws
    | k8s-aws-v1 \.
    | ANSIBLE_VAULT
    | PuTTY-User-Key-File-
    | -data
    | Authorization
    | secret | token | key | passw | access
    | @
    | :\/\/
    | [0-9]+ \. [0-9]+ \.
    | sdg : ignore
  }xi;
  # The entropy rule matches any quoted string, so when it is enabled the prefilter has to
  # admit quotes too or it would silently veto exactly the lines that rule exists for.
  # Likewise the denylist customer names carry no fixed token of their own.
  my $extra = $ENTROPY_ON ? qr/["']/ : undef;
  $extra = qr/(?:$extra|$CUSTOMER_RE)/ if $CUSTOMER_RE;
  defined $extra ? qr/(?:$alts|$extra)/ : $alts;
};

sub scan_line {
  my ($text) = @_;

  return unless $text =~ $PREFILTER;

  # Inline suppression: `sdg:ignore` excuses the whole line, `sdg:ignore email,jwt`
  # excuses just those categories. Kept narrow on purpose - the alternative is the user
  # reaching for --no-verify, which turns the guard off for the whole commit.
  if ($text =~ /sdg:ignore(?::|\s+)([A-Za-z0-9_\-]+(?:\s*,\s*[A-Za-z0-9_\-]+)*)/) {
    @SUPPRESS = split /\s*,\s*/, $1;
  } elsif ($text =~ /sdg:ignore/) {
    $SUPPRESS_ALL = 1;
  }

  # Field/key name at the start of the line (`password: "..."`, `"token": "..."`) - the
  # reported key for categories that have no key of their own.
  $LINE_KEY = ($text =~ /\A[ \t]*"?([A-Za-z0-9_.\-]+)"?[ \t]*[:=]/) ? $1 : '';

  if ($text =~ /-----BEGIN[ A-Z]*PRIVATE KEY-----/) { hit('private-key', $&); }
  # PuTTY private key files start with this header; they carry key material even without a
  # PEM BEGIN block.
  if ($text =~ /PuTTY-User-Key-File-\d+:/) { hit('private-key', $&); }

  for my $p (@PREFIXED) {
    my ($label, $re) = @$p;
    if ($text =~ $re) { hit($label, $&); }
  }

  if ($text =~ /eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}/) {
    hit('jwt-token', $&);
  }

  # AWS secret access keys have no recognizable prefix, so only the adjacency check
  # catches them: `aws_secret_access_key = <40 chars>`.
  if ($text =~ /(?:aws[_-]?)?secret[_-]?access[_-]?key[[:space:]]*[:=][[:space:]]*["']?([A-Za-z0-9\/+=]{40})/i) {
    hit('aws-secret-key', $1);
  }

  if ($text =~ /$K8S_CREDENTIAL/) { hit('k8s-credential', $1); }

  # Inline credentials in a connection string. This is the one that used to slip through
  # with only the host reported: `redis://:<password>@<host>:6379` has no credential
  # keyword, and the empty username means the email rule doesn't fire either, so the report
  # said "private-ip" and the password went straight into the commit.
  if ($text =~ /$URL_CREDENTIAL/) {
    hit('url-credential', $1);
    # The email rule would otherwise also match the password@host tail of the same URL,
    # reporting a connection string as an email and rewriting the URL out of shape.
    $IN_URL = 1;
  }

  # HTTP Basic auth header carries base64(user:password). Distinctive in this form.
  if ($text =~ /Authorization[[:space:]]*:[[:space:]]*Basic[[:space:]]+([A-Za-z0-9+\/=]{20,})/i) {
    hit('basic-auth', $1);
  }

  # Generic credential assignment. No word-boundary on the keyword: it only needs to be
  # present as a substring (rabbitmq_password, API_KEY_2, ...) and \b would treat "_" as a
  # word character and miss nearly every real identifier of that shape.
  while ($text =~ /$CRED_ASSIGN/g) {
    my ($key, $quote, $value) = ($1, $2, $3);
    # An unquoted dotted-identifier chain (data.x.y, var.x, module.x.y, ...) is an
    # HCL/code reference, not a literal secret - e.g. Terraform's
    # `token = data.google_client_config.default.access_token`.
    next if $quote eq '' && $value =~ $DOTTED_REF;
    hit('credential-assignment', $value, $key);
  }

  # A hardcoded literal used as a ternary fallback (`x != "" ? x : "literal"`) slips past
  # the adjacency check above, since the value right after the keyword's operator is the
  # var/local reference, not the literal. If the line has a credential keyword *and* looks
  # like a ternary (has both "?" and ":"), treat every quoted literal on it as a finding.
  if ($text =~ /\?/ && $text =~ /:/ && $text =~ $CRED_KEYWORD) {
    while ($text =~ /["']$CRED_VALUE["']/g) {
      hit('credential-assignment', $&);
    }
  }

  # The lookbehind keeps a match from starting mid-number, so version-like runs such as
  # `2024.01.01.02` don't register as an address.
  while ($text =~ /(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})/g) {
    my $ip = $1;
    next if $ip =~ $IP_IGNORED;
    if ($ip =~ $IP_PRIVATE) { hit('private-ip', $ip); }
    else                    { hit('public-ip', $ip); }
  }

  unless ($IN_URL) {
    while ($text =~ /([A-Za-z0-9._%+\-]+\@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})/g) {
      my $addr = $1;
      next if $addr =~ $EMAIL_ALLOW;
      hit('email', $addr);
    }
  }

  if ($ENTROPY_ON) {
    while ($text =~ /$ENTROPY_RE/g) {
      my $v = $1;
      next if $v =~ /\A(?:REDACTED|<REDACTED)/;
      # All-hex strings are almost always a hash or a digest (a checksum, an object id), not
      # a credential - and they are exactly the shape this rule would otherwise drown in.
      next if $v =~ /\A[0-9a-fA-F]+\z/;
      next if shannon($v) < $ENTROPY_MIN;
      hit('high-entropy', $v);
    }
  }

  if ($CUSTOMER_RE && $text =~ $CUSTOMER_RE) { hit('customer-name', $&); }
}

# --- Diff parsing ------------------------------------------------------------

my %UNESC = ('t' => "\t", 'n' => "\n", 'r' => "\r", '"' => '"', '\\' => '\\');

# git quotes a path in C style when it contains unusual characters. Unquote it, but keep
# the quoted form if unquoting would introduce a newline - that can't round-trip through
# the line-oriented tables below, and the quoted spelling still identifies the file.
sub unquote_path {
  my ($p) = @_;
  return $p unless length($p) > 1 && substr($p, 0, 1) eq '"' && substr($p, -1) eq '"';
  my $d = substr($p, 1, length($p) - 2);
  $d =~ s/\\([0-7]{1,3})/chr(oct($1))/ge;
  $d =~ s/\\(.)/exists $UNESC{$1} ? $UNESC{$1} : $1/ge;
  return $d =~ /\n/ ? $p : $d;
}

# parse_diff FH CALLBACK - walk `git diff -U0` (or `git log -p -U0 --full-diff`) output,
# calling CALLBACK(file_index, new_line_number, added_line_text) for every added line.
# Returns the ordered list of file paths seen (a file's index is its position in it).
sub parse_diff {
  my ($fh, $cb) = @_;
  my %index_of;
  my @paths;
  my $idx = -1;
  my $lineno = 0;
  my $in_hunk = 0;
  my $skip_file = 0;

  while (defined(my $line = <$fh>)) {
    $line =~ s/\n\z//;

    # These two appear at every file/commit boundary and must be recognized whatever state
    # the previous file's hunks left us in - otherwise the parser never leaves a hunk and
    # starts treating the next file's metadata as added content.
    if ($line =~ /\Adiff --git /) { $in_hunk = 0; next; }
    if ($line =~ /\Acommit ([0-9a-f]{7,40})(?:\s|\z)/) {
      # Short form in the report: 40 characters would wrap every finding line, and the
      # first 12 are what `git log --oneline` style output and the fix instructions use.
      $COMMIT = substr($1, 0, 12);
      $in_hunk = 0;
      next;
    }

    # Everything else before the first @@ of a file is diff/commit metadata; only the file
    # header and the hunk header matter. Keeping the two regions strictly separate is what
    # stops an added line whose content starts with "++ b/" or "    " from being mistaken
    # for a header and from throwing the line counter off.
    if (!$in_hunk) {
      if ($line =~ /\A\+\+\+ (.*)\z/) {
        my $path = unquote_path($1);
        $path =~ s{\Ab/}{};
        if (!exists $index_of{$path}) { $index_of{$path} = scalar @paths; push @paths, $path; }
        $idx = $index_of{$path};
        $skip_file = path_ignored($path);
        next;
      }
      if ($line =~ /\A\@\@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? \@\@/) {
        $lineno = $1 - 1;
        $in_hunk = 1;
        next;
      }
      next;
    }

    if ($line =~ /\A\+(.*)\z/s) {
      $lineno++;
      $cb->($idx, $lineno, $1) unless $skip_file;
    } elsif ($line =~ /\A /) {
      $lineno++;
    }
    # "-" (removed) lines and "\ No newline at end of file" need no handling.
  }
  return \@paths;
}

# --- File table --------------------------------------------------------------
# idx <TAB> path, shared by every mode so findings can be turned back into file names.

sub write_paths {
  my ($file, $paths) = @_;
  return unless defined $file;
  open(my $fh, '>', $file) or return;
  print {$fh} join("\t", $_, $paths->[$_]), "\n" for 0 .. $#$paths;
  close $fh;
}

sub read_paths_file {
  my ($file) = @_;
  my @pairs;
  return \@pairs unless defined $file && -f $file;
  open(my $fh, '<', $file) or return \@pairs;
  while (my $line = <$fh>) {
    chomp $line;
    my ($idx, $path) = split /\t/, $line, 2;
    push @pairs, [ $idx, $path ] if defined $path;
  }
  close $fh;
  return \@pairs;
}

sub read_path_list {
  my ($fh) = @_;
  my @list;
  while (my $line = <$fh>) {
    chomp $line;
    next if $line eq '';
    if ($line =~ /\A[^\t]*\t/) {
      my ($idx, $path) = split /\t/, $line, 2;
      push @list, [ $idx, $path ];
    } else {
      push @list, [ scalar(@list), $line ];
    }
  }
  return \@list;
}

# --- Modes -------------------------------------------------------------------

if ($mode eq 'scan') {
  my $paths = parse_diff(\*STDIN, sub {
    my ($idx, $lineno, $text) = @_;
    reset_line();
    scan_line($text);
    emit_line($idx, $lineno);
  });
  write_paths($ENV{SDG_PATHS_FILE}, $paths);
  finish();
}

if ($mode eq 'split') {
  my $chunks = shift(@ARGV) || 1;
  my $total_bytes = shift(@ARGV) || 0;
  $chunks = 1 if $chunks < 1;
  $chunks = 16 if $chunks > 16;

  my $work_dir = $ENV{SDG_WORK_DIR} or die "split mode needs SDG_WORK_DIR\n";
  my @fh;
  for my $i (1 .. $chunks) {
    open(my $f, '>', "$work_dir/chunk.$i") or die "cannot write $work_dir/chunk.$i: $!\n";
    push @fh, $f;
  }

  my $quota = $total_bytes > 0 ? int($total_bytes / $chunks) + 1 : 0;
  my $cur = 0;
  my $written = 0;

  my $paths = parse_diff(\*STDIN, sub {
    my ($idx, $lineno, $text) = @_;
    print { $fh[$cur] } join("\t", $idx, $lineno, $text), "\n";
    $written += length($text) + 12;
    # Roll over to the next chunk once this one has had its share. Splitting mid-file is
    # fine: every record carries its file index and line number, and the caller re-sorts
    # the merged findings by index/line afterwards.
    if ($quota && $written >= $quota && $cur < $chunks - 1) { $cur++; $written = 0; }
  });
  close $_ for @fh;

  write_paths($ENV{SDG_PATHS_FILE}, $paths);
  finish();
}

if ($mode eq 'detect') {
  while (defined(my $rec = <STDIN>)) {
    $rec =~ s/\n\z//;
    my ($idx, $lineno, $text) = split(/\t/, $rec, 3);
    next unless defined $text;
    reset_line();
    scan_line($text);
    emit_line($idx, $lineno);
  }
  finish();
}

if ($mode eq 'names') {
  # Credential-bearing filenames among the files the caller is about to commit, push or
  # scan. Paths that already have an index in the file table keep it; ones with no
  # parseable text at all (binaries, mode-only changes) are appended so every finding
  # still resolves to a name the report can print.
  my $pairs = read_paths_file($ENV{SDG_PATHS_FILE});
  my @paths = map { $_->[1] } @$pairs;
  my %idx_of = map { $_->[1] => $_->[0] } @$pairs;

  while (defined(my $path = <STDIN>)) {
    $path =~ s/\n\z//;
    next if $path eq '';
    next if path_ignored($path);
    my $idx;
    if (exists $idx_of{$path}) { $idx = $idx_of{$path}; }
    else { $idx = scalar @paths; $idx_of{$path} = $idx; push @paths, $path; }
    $SUPPRESSED++ if path_ignored($path);
    reset_line();
    $COMMIT = '';
    hit_name($path);
    emit_line($idx, 0);
  }
  write_paths($ENV{SDG_PATHS_FILE}, \@paths);
  finish();
}

if ($mode eq 'blobs') {
  # Whole-repo scan. Reads `git cat-file --batch` framing on stdin (sha, type, size,
  # contents, newline) and scans every unique blob, instead of rendering every patch in
  # history. Three reasons this is the right unit for "is this repo dirty, ever":
  #   * every distinct version of every file is examined, including files that were later
  #     deleted - a secret that lived in a file removed three years ago is still on disk;
  #   * cost scales with the size of the repository rather than with the cumulative size of
  #     its history, so a long-lived repo doesn't fall over;
  #   * a blob is identified by content, so the same secret committed on ten branches is
  #     scanned once and reported with the commits that contain it.
  #
  # $SDG_BLOBMAP maps blob sha to a path (written by the caller from `rev-list --objects`);
  # $SDG_MAX_BLOB_BYTES skips pathologically large blobs (reported, never silently).
  my $max_blob = $ENV{SDG_MAX_BLOB_BYTES} || 5 * 1024 * 1024;
  $max_blob = 0 + $max_blob if $max_blob =~ /\A\d+\z/;

  my (%path_of, %idx_of_path, @paths);
  if (defined $ENV{SDG_BLOBMAP} && -f $ENV{SDG_BLOBMAP}) {
    open(my $m, '<', $ENV{SDG_BLOBMAP}) or die "cannot read $ENV{SDG_BLOBMAP}: $!\n";
    while (my $line = <$m>) {
      chomp $line;
      my ($sha, $path) = split(/\t/, $line, 2);
      next unless defined $path;
      $path_of{$sha} = $path;
      # The index is per *path*, not per blob: every revision of a file shares one index, so
      # the report groups by file and a secret that survived twelve revisions is one finding
      # with a count of twelve, rather than twelve near-identical lines.
      unless (exists $idx_of_path{$path}) {
        $idx_of_path{$path} = scalar @paths;
        push @paths, $path;
      }
    }
    close $m;
  }
  write_paths($ENV{SDG_PATHS_FILE}, \@paths);

  binmode STDIN;
  %BLOB_ROWS = (); @BLOB_ORDER = (); %BLOB_SEEN = ();
  my ($skipped, $blobs) = (0, 0);

  while (defined(my $header = <STDIN>)) {
    $header =~ s/\n\z//;
    my ($sha, $type, $size) = split / /, $header, 3;
    last if !defined $type;               # no type: the stream is finished or malformed
    if (!defined $size || $size !~ /\A\d+\z/) {
      # "<oid> missing" - nothing to read for this entry.
      next;
    }
    my $content = '';
    my $got = 0;
    while ($got < $size) {
      my $read = read(STDIN, my $buf, $size - $got);
      last unless defined $read && $read > 0;
      $content .= $buf;
      $got += $read;
    }
    read(STDIN, my $term, 1);            # the newline git writes after the contents

    next unless $type eq 'blob';
    $blobs++;
    my $path = $path_of{$sha};
    next unless defined $path;
    my $idx = $idx_of_path{$path};
    if (path_ignored($path)) { $skipped++; next; }

    reset_line();
    my $binary = (index($content, "\0") != -1);
    if ($size > $max_blob) {
      $skipped++;
      $content = '';
      $binary = 1;
    }

    if ($binary) {
      # Content is unreadable (binary or oversized) but the path can still be the secret.
      hit_name($path);
    } else {
      my $lineno = 0;
      for my $line (split /\n/, $content, -1) {
        $lineno++;
        reset_line();          # per line, or a hit leaks onto every line after it
        scan_line($line);
        emit_findings($idx, $lineno, $sha);
      }
    }
    reset_line();
    hit_name($path) if $binary;
    emit_findings($idx, 0, $sha);
  }

  # Rows are deduplicated on (path, line, label, masked): one secret that persisted across
  # fifty revisions of a file is one problem, not fifty. The count says how many blob
  # versions it appeared in.
  for my $key (@BLOB_ORDER) {
    my $r = $BLOB_ROWS{$key};
    print join("\t", @{$r}[0 .. 5], '-', $r->[6], $BLOB_SEEN{$key}), "\n";
  }
  print STDERR "sdg-blobs=$blobs skipped=$skipped\n";
  finish();
}

if ($mode eq 'files') {
  my $list = read_path_list(\*STDIN);
  write_paths($ENV{SDG_PATHS_FILE}, [ map { $_->[1] } @$list ]);
  for my $entry (@$list) {
    my ($idx, $path) = @$entry;
    next if path_ignored($path);
    next unless -f $path && -r $path;
    reset_line();
    # The filename check runs on every file, not just unreadable ones: a .pem or .env
    # that happens to be plain text still has no business being in the repo.
    hit_name($path);
    emit_line($idx, 0);
    reset_line();
    open(my $fh, '<', $path) or next;
    binmode $fh;
    my $lineno = 0;
    while (defined(my $line = <$fh>)) {
      $lineno++;
      if ($lineno == 1 && $line =~ /\x00/) { last; }   # binary: content can't be scanned
      chomp(my $text = $line);
      # Per line, not per file: without this a hit on line 1 is re-reported on every line
      # below it, because the hit list is only cleared here. It cost a folder scan on a
      # real file before it was caught - the unit tests missed it because each of their
      # probes is a single line.
      reset_line();
      scan_line($text);
      emit_line($idx, $lineno);
    }
    close $fh;
  }
  finish();
}

die "unknown mode '$mode' (expected scan, split, detect, names, or files)\n";
