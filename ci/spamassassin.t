#!/usr/bin/perl
# Runs the shipped SpamAssassin files (.pre, .cf, .pm) inside a real
# Mail::SpamAssassin against a fake backend on 127.0.0.1.
#
#   prove ci/spamassassin.t        (needs the spamassassin package, no network)
use strict;
use warnings;

use Cwd qw(abs_path);
use File::Basename qw(dirname);
use File::Copy qw(copy);
use File::Temp qw(tempdir);
use IO::Socket::INET;
use JSON::PP ();
use Test::More;
use Time::HiRes qw(sleep time);

use Mail::SpamAssassin;
use Mail::SpamAssassin::Logger;

my $SRC   = abs_path(dirname(__FILE__) . '/../spamassassin');
my $TMP   = tempdir(CLEANUP => 1);
my $TOKEN = 'test-token-4711';
my $MAIL  = "From: a\@example.com\nSubject: t\xe9st\nMessage-Id: <1\@example.com>\n\nbody \xff\n";

my $HIT = '{"dcc":{"action":"reject","bulk":16777200},"razor":{"hit":true},"pyzor":{"count":42,"wl":0}}';
my $MISS = '{"dcc":{"action":"unknown","bulk":null},"razor":{"hit":false},"pyzor":{"count":0,"wl":0}}';

# --- fake backend: answers with the bytes in $TMP/reply, logs each request -----

my $listen = IO::Socket::INET->new(Listen => 5, LocalAddr => '127.0.0.1') or die "listen: $!";
my $PORT = $listen->sockport;
my $server = fork() // die "fork: $!";
if (!$server) {
  $SIG{PIPE} = 'IGNORE';
  while (my $c = $listen->accept) {
    my ($head, $len, $body) = ('', 0, '');
    while (my $line = <$c>) {
      last if $line =~ /^\r?\n/;
      $head .= $line;
      $len = $1 if $line =~ /^content-length:\s*(\d+)/i;
    }
    read $c, $body, $len if $len;
    open my $log, '>>', "$TMP/requests" or die $!;
    print {$log} JSON::PP->new->latin1->encode({ head => $head, body => $body }), "\n";
    close $log;
    my $reply = slurp("$TMP/reply");
    if ($reply eq 'DRIP') {
      print {$c} "HTTP/1.1 200 OK\r\n";
      for (1 .. 20) { print {$c} "X-Drip: 1\r\n" or last; $c->flush or last; sleep 0.5 }
    } else {
      print {$c} $reply;
    }
    close $c;
  }
  exit 0;
}
close $listen;
END { if ($server) { my $rc = $?; kill 'KILL', $server; waitpid $server, 0; $? = $rc } }

sub slurp { my ($f) = @_; open my $h, '<', $f or return ''; local $/; return scalar(<$h>) // '' }
sub spew { my ($f, $data) = @_; open my $h, '>', $f or die "$f: $!"; print {$h} $data; close $h or die $!; return }

sub reply {
  my ($body, $status, $extra) = @_;
  spew("$TMP/reply", 'HTTP/1.1 ' . ($status // '200 OK') . "\r\nContent-Length: " . length($body)
    . "\r\nConnection: close\r\n" . ($extra // '') . "\r\n$body");
  unlink "$TMP/requests";
  return;
}

sub requests { return map { JSON::PP->new->latin1->decode($_) } split /\n/, slurp("$TMP/requests") }

# --- SpamAssassin with the shipped files installed ------------------------------

my $site = "$TMP/site";
mkdir $site or die $!;
mkdir "$TMP/empty" or die $!;
copy("$SRC/$_", "$site/$_") or die "$_: $!"
  for qw(DccRazorPyzor.pm dcc_razor_pyzor.pre dcc_razor_pyzor.cf);
spew("$site/a_stock.pre", join '', map { "loadplugin Mail::SpamAssassin::Plugin::$_\n" }
  qw(Check DCC Razor2 Pyzor));

sub sa {
  my ($cf, %opt) = @_;
  spew("$site/local.cf", "drp_url http://127.0.0.1:$PORT/\ndrp_token $TOKEN\n" . ($cf // ''));
  my $sa = Mail::SpamAssassin->new({
    rules_filename       => "$TMP/empty",
    site_rules_filename  => $site,
    userprefs_filename   => "$TMP/no-such-prefs",
    home_dir_for_helpers => $TMP,
    dont_copy_prefs      => 1,
    %opt,
  });
  $sa->init(1);
  return $sa;
}

# Scan $MAIL and return "RULE RULE ..." sorted, plus the score.
sub scan {
  my ($sa, $mail) = @_;
  my $msg = $sa->parse($mail // $MAIL);
  my $status = $sa->check($msg);
  my $hits = join ' ', sort grep { /^DRP_/ } split /,/, $status->get_names_of_tests_hit;
  my $score = $status->get_score;
  my $report = $status->get_report // '';
  $status->finish;
  $msg->finish;
  return wantarray ? ($hits, $score, $report) : $hits;
}

Mail::SpamAssassin::Logger::add(method => 'file', filename => "$TMP/log");
Mail::SpamAssassin::Logger::add_facilities('drp');

my $sa = sa();

# --- shipped configuration --------------------------------------------------------

is(sa(undef, local_tests_only => 1)->lint_rules, 0, 'shipped .pre and .cf lint clean');
is($sa->{conf}->{"use_$_"}, 0, "stock $_ plugin is switched off") for qw(dcc razor2 pyzor);

# --- verdicts ---------------------------------------------------------------------

reply($HIT);
my ($hits, $score) = scan($sa);
is($hits, 'DRP_DCC_BULK DRP_PYZOR DRP_RAZOR', 'all three networks hit');
cmp_ok(abs($score - (1.1 + 1.729 + 1.985)), '<', 0.001, 'shipped scores add up');
my @req = requests();
is(scalar @req, 1, 'three rules cost one request');
like($req[0]{head}, qr{^POST /check HTTP}, 'POST /check, trailing slash in drp_url dropped');
like($req[0]{head}, qr/^X-DRP-Token: \Q$TOKEN\E\r?$/mi, 'token header sent');
like($req[0]{head}, qr{^Content-Type: message/rfc822\r?$}mi, 'content type sent');
is($req[0]{body}, $MAIL, 'message sent byte for byte, 8-bit included');

reply($MISS);
is(scan($sa), '', 'clean verdict hits nothing; previous verdict not reused');

my %verdict = (
  'pyzor below threshold'         => ['{"pyzor":{"count":4,"wl":0}}', ''],
  'pyzor at threshold'            => ['{"pyzor":{"count":5,"wl":0}}', 'DRP_PYZOR'],
  'pyzor whitelisted'             => ['{"pyzor":{"count":500,"wl":1}}', ''],
  'pyzor count is not a number'   => ['{"pyzor":{"count":"many","wl":0}}', ''],
  'dcc accept'                    => ['{"dcc":{"action":"accept","bulk":null}}', ''],
  'dcc reject without a count'    => ['{"dcc":{"action":"reject","bulk":null}}', 'DRP_DCC_BULK'],
  'razor only'                    => ['{"razor":{"hit":true}}', 'DRP_RAZOR'],
  'sections of the wrong type'    => ['{"dcc":"reject","razor":[1],"pyzor":7}', ''],
  'JSON that is not an object'    => ['[1,2]', ''],
  'not JSON'                      => ['<html>', ''],
);
for my $name (sort keys %verdict) {
  reply($verdict{$name}[0]);
  is(scan($sa), $verdict{$name}[1], $name);
}

{
  my $strict = sa("full DRP_PYZOR eval:check_drp_pyzor('100')\n");
  reply('{"pyzor":{"count":99,"wl":0}}');
  is(scan($strict), '', 'raised pyzor threshold: 99 is below 100');
  reply('{"pyzor":{"count":100,"wl":0}}');
  is(scan($strict), 'DRP_PYZOR', 'raised pyzor threshold: 100 hits');
}

# --- failures score nothing and cost one request --------------------------------------

for my $case (['401 Unauthorized', qr/HTTP 401, check drp_token/], ['503 Busy', qr/HTTP 503/]) {
  unlink "$TMP/log";
  Mail::SpamAssassin::Logger::remove('file');
  Mail::SpamAssassin::Logger::add(method => 'file', filename => "$TMP/log");
  reply($HIT, $case->[0]);
  is(scan($sa), '', "$case->[0]: no hits even with a verdict in the body");
  is(scalar(requests()), 1, "$case->[0]: one request, not one per rule");
  like(slurp("$TMP/log"), $case->[1], "$case->[0]: reason logged");
  unlike(slurp("$TMP/log"), qr/\Q$TOKEN\E/, "$case->[0]: token not logged");
}

# 303 is the one redirect HTTP::Tiny would follow after a POST.
reply($HIT, '303 See Other', "Location: http://127.0.0.1:$PORT/elsewhere\r\n");
is(scan($sa), '', 'redirect: no hits');
is(scalar(requests()), 1, 'redirect not followed');

reply($HIT . ' ' x 200_000);
is(scan($sa), '', 'oversized answer dropped, valid JSON or not');

{
  my $free = IO::Socket::INET->new(Listen => 1, LocalAddr => '127.0.0.1') or die $!;
  my $closed = $free->sockport;
  close $free;
  is(scan(sa("drp_url http://127.0.0.1:$closed\n")), '', 'backend down: no hits, scan completes');
}

{
  my $slow = sa("drp_timeout 2\n");
  spew("$TMP/reply", 'DRIP');
  my $t0 = time;
  is(scan($slow), '', 'dripping backend: no hits');
  my $took = time - $t0;
  cmp_ok($took, '<', 5, 'drp_timeout bounds the whole request');
  cmp_ok($took, '>', 1, 'the dripping request did run');
  sleep 1; # let the fake backend notice the closed socket
}

# --- when no request may leave ------------------------------------------------------

reply($HIT);
is(scan(sa(undef, local_tests_only => 1)), '', 'spamassassin -L: no hits');
is(scan(sa("use_drp 0\n")), '', 'use_drp 0: no hits');
is(scan(sa('drp_max_size ' . (length($MAIL) - 1) . "\n")), '', 'one byte over drp_max_size: no hits');
is(scalar(requests()), 0, 'none of these sent a request');
isnt(scan(sa('drp_max_size ' . length($MAIL) . "\n")), '', 'exactly drp_max_size is checked');

{
  local @ENV{qw(http_proxy no_proxy)} = ('http://127.0.0.1:1', '');
  isnt(scan($sa), '', 'http_proxy from the environment is ignored');
}

# --- user_prefs may switch the plugin off, not redirect it -------------------------------

{
  my $user = sa();
  spew("$TMP/prefs", "drp_url http://192.0.2.1\ndrp_token stolen\nuse_drp 0\n");
  $user->read_scoreonly_config("$TMP/prefs");
  is($user->{conf}->{drp_url}, "http://127.0.0.1:$PORT/", 'user_prefs cannot change drp_url');
  is($user->{conf}->{drp_token}, $TOKEN, 'user_prefs cannot change drp_token');
  is($user->{conf}->{use_drp}, 0, 'user_prefs can set use_drp');
}

# --- report and revoke ----------------------------------------------------------------------

for my $case (['report_as_spam', 'report', '{"dcc":true,"razor":false,"pyzor":false}'],
              ['revoke_as_spam', 'revoke', '{"dcc":null,"razor":true,"pyzor":true}']) {
  my ($method, $action, $ok) = @$case;
  my $msg = $sa->parse($MAIL);
  reply($ok);
  ok($sa->$method($msg, {}), "$action: success when one network accepts");
  my @r = requests();
  is(scalar @r, 1, "$action: one request");
  like($r[0]{head}, qr{^POST /$action HTTP}, "$action: right endpoint");
  is($r[0]{body}, $MAIL, "$action: original message sent");

  local $SIG{__WARN__} = sub { }; # "no reporting methods available"
  reply('{"dcc":false,"razor":false,"pyzor":false}');
  ok(!$sa->$method($msg, {}), "$action: failure when all networks refuse");
  reply('', '503 Busy');
  ok(!$sa->$method($msg, {}), "$action: failure when the backend fails");
  reply($ok);
  ok(!$sa->$method($msg, { dont_report_to_razor => 1 }), "$action: opt-out honoured");
  is(scalar(requests()), 0, "$action: opt-out sends nothing");
  ok(!sa(undef, local_tests_only => 1)->$method($msg, {}), "$action: spamassassin -L fails");
  is(scalar(requests()), 0, "$action: spamassassin -L sends nothing");
  $msg->finish;
}

done_testing();
