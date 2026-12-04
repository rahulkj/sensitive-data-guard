#!/usr/bin/env perl
#
# redact.pl - apply sensitive-data-guard placeholders in place.
#
# Reads "<file> <TAB> <label,label,...>" records on stdin, rewrites each file with this
# tool's placeholders for exactly the labels the scan flagged in it, and prints the path
# of every file it actually changed on stdout.
#
# Each file is read once, rewritten once, and swapped in atomically via a temp file in the
# same directory (mode preserved). Doing the whole file in one pass matters twice over: it
# is one read+write per file instead of one per category, and the whole-file view is what
# lets a private-key *block* be replaced rather than just its BEGIN line.
#
# Placeholders are deliberately chosen so they no longer match the detection patterns in
# scan.pl - a re-scan of a redacted file comes back clean instead of re-flagging its own
# output.
#
# Env:
#   SDG_MAX_REDACT_BYTES  skip (and report) files larger than this (default 64 MB)

use strict;
use warnings;

my $MAX = $ENV{SDG_MAX_REDACT_BYTES} || 64 * 1024 * 1024;
$MAX = 0 + $MAX if $MAX =~ /\A\d+\z/;

my $CUSTOMER_RE;
{
  my $pat = $ENV{SDG_CUSTOMER_PATTERN};
  if (defined $pat && length $pat) {
    my $re = eval { qr/$pat/i };
    $CUSTOMER_RE = $re if $re;
  }
}

# /i here for the same reason as in scan.pl: an interpolated qr// does not inherit the
# outer pattern's flags, so the ternary-fallback check would miss every snake_case or
# mixed-case credential name if the flag lived only on the caller.
my $CRED_KEYWORD = qr/(?:api[_-]?key|secret|token|passwd|password|access[_-]?key)/i;

sub redact_text {
  my ($text, $need) = @_;

  # Private key material: replace the whole BEGIN..END block. Needs the whole-file view,
  # which is why this runs before the line loop below.
  if ($need->{'private-key'}) {
    $text =~ s/-----BEGIN[ A-Z]*PRIVATE KEY-----.*?-----END[ A-Z]*PRIVATE KEY-----/<REDACTED_PRIVATE_KEY_MATERIAL>/gs;
    # PuTTY private keys: header through the Private-MAC line (or whole file if missing).
    $text =~ s/PuTTY-User-Key-File-\d+:.*?(?:\nPrivate-MAC:[^\n]*|\z)/<REDACTED_PRIVATE_KEY_MATERIAL>/gs;
  }

  if ($need->{'aws-key'})         { $text =~ s/(?:AKIA|ASIA)[0-9A-Z]{16}/<REDACTED_AWS_ACCESS_KEY>/g; }
  if ($need->{'jwt-token'})       { $text =~ s/eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}/<REDACTED_JWT>/g; }
  # `!`-delimited, not `{}`: perl's brace matcher inside s{...}{...} miscounts a `{30,}`
  # quantifier and closes the pattern early.
  if ($need->{'github-token'})    { $text =~ s!gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}!<REDACTED_GITHUB_TOKEN>!g; }
  if ($need->{'slack-token'})     { $text =~ s!xox[baprse]-[A-Za-z0-9-]{10,}!<REDACTED_SLACK_TOKEN>!g; }
  if ($need->{'stripe-key'})      { $text =~ s!sk_(?:live|test)_[A-Za-z0-9]{16,}!<REDACTED_STRIPE_KEY>!g; }
  if ($need->{'sendgrid-key'})    { $text =~ s!SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}!<REDACTED_SENDGRID_KEY>!g; }
  if ($need->{'google-api-key'})  { $text =~ s!AIza[A-Za-z0-9_\-]{30,}!<REDACTED_GOOGLE_API_KEY>!g; }
  if ($need->{'gcp-oauth-token'}) { $text =~ s!ya29\.[A-Za-z0-9_\-]{20,}!<REDACTED_GCP_OAUTH_TOKEN>!g; }
  if ($need->{'gcp-client-secret'}) { $text =~ s!GOCSPX-[A-Za-z0-9_\-]{20,}!<REDACTED_GCP_CLIENT_SECRET>!g; }
  if ($need->{'gitlab-token'})  { $text =~ s!gl(?:pat|dtt|dpt|soat|ft|rt)-[A-Za-z0-9_\-]{20,}!<REDACTED_GITLAB_TOKEN>!g; }
  if ($need->{'npm-token'})     { $text =~ s!npm_[A-Za-z0-9]{36}!<REDACTED_NPM_TOKEN>!g; }
  if ($need->{'pypi-token'})    { $text =~ s!pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}!<REDACTED_PYPI_TOKEN>!g; }
  if ($need->{'openai-key'})    { $text =~ s!sk-(?:proj|svcacct)-[A-Za-z0-9_\-]{20,}!<REDACTED_OPENAI_KEY>!g; }
  if ($need->{'anthropic-key'}) { $text =~ s!sk-ant-[A-Za-z0-9_\-]{20,}!<REDACTED_ANTHROPIC_KEY>!g; }
  if ($need->{'huggingface-token'}) { $text =~ s!hf_[A-Za-z0-9]{20,}!<REDACTED_HUGGINGFACE_TOKEN>!g; }
  if ($need->{'digitalocean-token'}) { $text =~ s!do[opr]_v1_[A-Za-z0-9]{40,}!<REDACTED_DIGITALOCEAN_TOKEN>!g; }
  if ($need->{'age-secret-key'}) { $text =~ s!AGE-SECRET-KEY-1[0-9A-Z]{58}!<REDACTED_AGE_SECRET_KEY>!g; }
  if ($need->{'slack-webhook'}) { $text =~ s!(hooks\.slack\.com/services/T[0-9A-Z]{7,}/B[0-9A-Z]{7,}/)[0-9a-zA-Z]{20,}!$1<REDACTED_SLACK_WEBHOOK>!g; }
  if ($need->{'discord-webhook'}) { $text =~ s!(discord(?:app)?\.com/api/webhooks/[0-9]{15,}/)[0-9A-Za-z_\-]{60,}!$1<REDACTED_DISCORD_WEBHOOK>!g; }
  if ($need->{'k8s-token'})     { $text =~ s!k8s-aws-v1\.[A-Za-z0-9\/+=._\-]{40,}!<REDACTED_K8S_TOKEN>!g; }
  if ($need->{'k8s-credential'}) {
    $text =~ s!((?:client-key-data|client-certificate-data|certificate-authority-data)[[:space:]]*[:=][[:space:]]*["']?)[A-Za-z0-9\/+=]{40,}!$1<REDACTED_K8S_CREDENTIAL>!gi;
  }
  # The 12-digit account ID inside an ARN: an identifier, not a credential, but one that
  # attributes a leaked key to the company. Same shape as the scan rule - the region/service
  # pair repeats, and the real ARN has an empty region (arn:aws:iam::123456789012:...).
  if ($need->{'aws-account-id'}) { $text =~ s!(arn:aws[a-z\-]*:(?:[a-z0-9\-]*:)*)\d{12}:!$1<REDACTED_AWS_ACCOUNT_ID>:!g; }
  # Inline credentials in a connection string. Only the password is replaced - the scheme,
  # username and host stay, so the line still reads as the URL it was. The placeholder is
  # bracketed rather than the bare REDACTED used elsewhere, because this rule's minimum
  # password length is 8 and a bare REDACTED is exactly 8 characters long: it would match
  # itself and the redacted URL would be flagged forever.
  if ($need->{'url-credential'}) {
    $text =~ s!((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis(?:s)?|amqps?|kafka|ldap|ldaps|ftps?|https?|jdbc:[a-z0-9]+|memcached|elasticsearch):\/\/[^\s\/@:"\x27<>]*:)[^\s\/@"\x27<>]{8,}@!$1<REDACTED_URL_CREDENTIAL>@!gi;
  }
  if ($need->{'basic-auth'}) {
    $text =~ s/(Authorization[[:space:]]*:[[:space:]]*Basic[[:space:]]+)[A-Za-z0-9+\/=]{20,}/$1<REDACTED_BASIC_AUTH>/gi;
  }
  if ($need->{'azure-storage-key'}) { $text =~ s!AccountKey=[A-Za-z0-9\/+]{60,}={0,2}!AccountKey=<REDACTED_AZURE_STORAGE_KEY>!g; }
  if ($need->{'azure-shared-access-key'}) { $text =~ s!SharedAccessKey=[A-Za-z0-9\/+]{30,}={0,2}!SharedAccessKey=<REDACTED_AZURE_SHARED_ACCESS_KEY>!g; }
  if ($need->{'azure-sas'}) {
    # Only the signature value is replaced, so the rest of the URL still reads as a URL.
    $text =~ s!((?:core\.windows\.net|azureedge\.net)[^\n"']*?sig(?:=|%3D))[A-Za-z0-9%+/=]{20,}!$1<REDACTED_AZURE_SAS_TOKEN>!g;
    $text =~ s!((?:SharedAccessSignature)[^\n"']*?sig(?:=|%3D))[A-Za-z0-9%+/=]{20,}!$1<REDACTED_AZURE_SAS_TOKEN>!g;
  }
  if ($need->{'jfrog-api-key'})   { $text =~ s/AKCp[a-zA-Z0-9]{10,}/<REDACTED_JFROG_API_KEY>/g; }
  if ($need->{'jfrog-access-token'}) { $text =~ s/cmVmdGtu[A-Za-z0-9]{10,}/<REDACTED_JFROG_ACCESS_TOKEN>/g; }

  if ($need->{'aws-secret-key'}) {
    $text =~ s/((?:aws[_-]?)?secret[_-]?access[_-]?key[[:space:]]*[:=][[:space:]]*["']?)([A-Za-z0-9\/+=]{40})/$1<REDACTED_AWS_SECRET_KEY>/gi;
  }

  # Generic credential assignment: keep the key name (including any suffix), replace only
  # the value. The dotted-identifier guard mirrors the scan side exactly, so HCL/Terraform
  # references (`token = data.google_client_config.default.access_token`) stay put.
  # Pattern on one line with / delimiters: a multi-line s{...} / s!...! pattern gets its
  # delimiter miscounted at the `{12,}` quantifier and silently stops matching, which would
  # leave every credential in the file unredacted.
  # The value class has to stay identical to scan.pl's, ~ and = included - a secret with a
  # tilde in it is detected but then never rewritten if the two drift apart.
  if ($need->{'credential-assignment'}) {
    $text =~ s/((?:api[_-]?key|secret|token|passwd|password|access[_-]?key)[A-Za-z0-9_-]*)(["\x27]?)([[:space:]]*[:=][[:space:]]*)(["\x27]?)([A-Za-z0-9\/+_.=\-~]{12,})(["\x27]?)/
      my ($k, $kq, $sep, $q1, $v, $q2) = ($1, $2, $3, $4, $5, $6);
      ($q1 eq '' && $v =~ m{\A[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+\z})
        ? "$k$kq$sep$q1$v$q2" : "$k$kq$sep${q1}REDACTED$q2"
    /gie;
  }

  # High-entropy values have no known shape to substitute, so redact the whole quoted
  # literal on any line that was flagged for it.
  if ($need->{'high-entropy'}) {
    my @lines = split /\n/, $text, -1;
    for my $line (@lines) {
      next unless $line =~ /["'][A-Za-z0-9\/+_\-]{24,}={0,2}["']/;
      $line =~ s/(["'])[A-Za-z0-9\/+_\-]{24,}={0,2}(["'])/$1REDACTED$2/g;
      $_ = $line;
    }
    $text = join "\n", @lines;
  }
  # Emails: anything off the allowlist becomes user@example.com.
  if ($need->{'email'}) {
    $text =~ s{([A-Za-z0-9._%+\-]+\@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})}{
      my $v = $1; ($v =~ m{\@(?:jfrog\.com|example\.com|test\.com|localhost|rahul\.win)$}i) ? $v : "user\@example.com"
    }ge;
  }

  # Public addresses only; 10.0.0.1/loopback/TEST-NET ranges are left for the private pass.
  if ($need->{'public-ip'}) {
    $text =~ s/((?:\d{1,3}\.){3}\d{1,3})/my $v = $1;
      ($v =~ m{^(?:10\.|192\.168\.|127\.|0\.0\.0\.0$|172\.(?:1[6-9]|2\d|3[01])\.|203\.0\.113\.|198\.51\.100\.|192\.0\.2\.)}) ? $v : "203.0.113.10"/ge;
  }

  # Mirror image of the pass above: only private ranges, and it leaves 10.0.0.1 alone so
  # a re-scan is clean.
  if ($need->{'private-ip'}) {
    $text =~ s/((?:\d{1,3}\.){3}\d{1,3})/my $v = $1;
      ($v eq "10.0.0.1" || $v !~ m{^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)}) ? $v : "10.0.0.1"/ge;
  }

  if ($need->{'customer-name'} && $CUSTOMER_RE) {
    # /-delimited, interpolated as a string rather than s{...}: the denylist pattern is
    # built with every metacharacter (including /) escaped by the caller, so it can only
    # ever be a pattern here, never code.
    $text =~ s/$CUSTOMER_RE/<REDACTED_CUSTOMER_NAME>/gi;
  }

  return $text;
}

# The credential-keyword ternary fallback (`x != "" ? x : "literal"`) has to be evaluated
# per line: applying it to a whole file would redact every long quoted string in every
# unrelated line of that file.
sub redact_ternary_lines {
  my ($text) = @_;
  my @lines = split /\n/, $text, -1;
  for my $i (0 .. $#lines) {
    my $line = $lines[$i];
    next unless $line =~ $CRED_KEYWORD && $line =~ /\?/ && $line =~ /:/;
    $line =~ s/(["'])([A-Za-z0-9\/+_.=\-~]{12,})(["'])/$1REDACTED$3/g;
    $lines[$i] = $line;
  }
  return join "\n", @lines;
}

while (defined(my $rec = <STDIN>)) {
  chomp $rec;
  next if $rec eq '';
  my ($file, $labels) = split /\t/, $rec, 2;
  next unless defined $file && length $file;

  my %need;
  for my $label (split /,/, (defined $labels ? $labels : '')) {
    $need{$label} = 1 if length $label;
  }
  next unless %need;

  if (!-f $file) {
    print STDERR "  ! not a regular file, left alone: $file\n";
    next;
  }
  my $size = -s $file;
  if ($MAX && $size > $MAX) {
    print STDERR "  ! too large to rewrite automatically ($size bytes > $MAX): $file\n";
    next;
  }

  open(my $in, '<', $file) or do { print STDERR "  ! cannot read: $file\n"; next; };
  binmode $in;
  local $/;
  my $original = <$in>;
  close $in;
  $original = '' unless defined $original;

  # Adjacency substitution first, then the per-line ternary fallback pass - the same order
  # as the scan-side rules they have to stay symmetric with.
  my $updated = redact_text($original, \%need);
  $updated = redact_ternary_lines($updated) if $need{'credential-assignment'};
  next if $updated eq $original;

  # Write to a sibling temp file and rename over the original, so an interrupted run can
  # never leave a half-redacted file behind. Mode is copied explicitly.
  my $tmp = "$file.sdg-redact.$$";
  my $out;
  if (!open($out, '>', $tmp)) {
    print STDERR "  ! cannot write next to: $file\n";
    next;
  }
  binmode $out;
  print {$out} $updated;
  close $out;
  my @st = stat($file);
  chmod($st[2] & 07777, $tmp) if @st;
  if (!rename($tmp, $file)) {
    unlink $tmp;
    print STDERR "  ! failed to replace: $file\n";
    next;
  }
  print "$file\n";
}
