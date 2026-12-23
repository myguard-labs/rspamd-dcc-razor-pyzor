# SpamAssassin plugin that checks a message against DCC, Razor and Pyzor through
# one HTTP request to the gozer backend. Rules, scores and settings live in
# dcc_razor_pyzor.cf; dcc_razor_pyzor.pre loads this file.

=head1 NAME

Mail::SpamAssassin::Plugin::DccRazorPyzor - query DCC, Razor and Pyzor via gozer

=head1 SYNOPSIS

  loadplugin Mail::SpamAssassin::Plugin::DccRazorPyzor DccRazorPyzor.pm

  drp_url    http://127.0.0.1:8077
  drp_token  the-shared-secret

  full DRP_DCC_BULK  eval:check_drp_dcc()
  full DRP_RAZOR     eval:check_drp_razor()
  full DRP_PYZOR     eval:check_drp_pyzor('5')

=head1 DESCRIPTION

The first DRP rule to run sends the raw message to C</check>; the other rules
reuse that answer. C<spamassassin --report> and C<--revoke> go to C</report> and
C</revoke>. Every failure is logged and scores nothing.

=cut

package Mail::SpamAssassin::Plugin::DccRazorPyzor;

use strict;
use warnings;

use HTTP::Tiny;
use JSON::PP ();
use Scalar::Util qw(looks_like_number);

use Mail::SpamAssassin::Logger;
use Mail::SpamAssassin::Plugin;
use Mail::SpamAssassin::Timeout;

our @ISA = qw(Mail::SpamAssassin::Plugin);

# A verdict is about 100 bytes; anything near this is not gozer answering.
use constant MAX_RESPONSE => 65536;

sub new {
  my ($class, $mailsa) = @_;
  $class = ref($class) || $class;
  my $self = $class->SUPER::new($mailsa);
  bless $self, $class;

  $self->register_eval_rule('check_drp_dcc');
  $self->register_eval_rule('check_drp_razor');
  $self->register_eval_rule('check_drp_pyzor');
  $self->set_config($mailsa->{conf});

  return $self;
}

=head1 SETTINGS

=over 4

=item use_drp (0|1)   (default: 1)

Turns the plugin off without unloading it.

=item drp_url URL   (default: http://127.0.0.1:8077)

Base URL of the backend, without C</check>.

=item drp_token SECRET

Shared secret; must equal the backend's C<GOZER_TOKEN>.

=item drp_timeout SECONDS   (default: 8)

Limit for the whole request. Keep it above C<GOZER_BACKEND_TIMEOUT>.

=item drp_max_size BYTES   (default: 1048576)

Larger messages are not checked or reported.

=back

=cut

sub set_config {
  my ($self, $conf) = @_;

  # is_admin keeps these out of user_prefs: a user who could change drp_url
  # would receive the token and the mail.
  $conf->{parser}->register_commands([
    {
      setting => 'use_drp',
      default => 1,
      type    => $Mail::SpamAssassin::Conf::CONF_TYPE_BOOL,
    },
    {
      setting  => 'drp_url',
      is_admin => 1,
      default  => 'http://127.0.0.1:8077',
      type     => $Mail::SpamAssassin::Conf::CONF_TYPE_STRING,
    },
    {
      setting  => 'drp_token',
      is_admin => 1,
      default  => '',
      type     => $Mail::SpamAssassin::Conf::CONF_TYPE_STRING,
    },
    {
      setting  => 'drp_timeout',
      is_admin => 1,
      default  => 8,
      type     => $Mail::SpamAssassin::Conf::CONF_TYPE_DURATION,
    },
    {
      setting  => 'drp_max_size',
      is_admin => 1,
      default  => 1024 * 1024,
      type     => $Mail::SpamAssassin::Conf::CONF_TYPE_NUMERIC,
    },
  ]);
  return;
}

# --- rules -------------------------------------------------------------------

# gozer answers "reject" only when DCC's body count has reached "many".
sub check_drp_dcc {
  my ($self, $pms, $full) = @_;
  my $dcc = $self->_section($pms, $full, 'dcc') or return 0;
  return 0 if ($dcc->{action} // '') ne 'reject';
  $pms->test_log('bulk=' . _count($dcc->{bulk})) if defined $dcc->{bulk};
  return 1;
}

sub check_drp_razor {
  my ($self, $pms, $full) = @_;
  my $razor = $self->_section($pms, $full, 'razor') or return 0;
  return $razor->{hit} ? 1 : 0;
}

# A whitelist entry on the Pyzor server cancels the hit, whatever the count.
sub check_drp_pyzor {
  my ($self, $pms, $full, $min) = @_;
  my $pyzor = $self->_section($pms, $full, 'pyzor') or return 0;
  my $count = _count($pyzor->{count});
  return 0 if _count($pyzor->{wl}) > 0 || $count < ($min || 5);
  $pms->test_log("count=$count");
  return 1;
}

sub _count {
  my ($value) = @_;
  return looks_like_number($value) ? int($value) : 0;
}

# One network's part of the verdict, or undef when there is none.
sub _section {
  my ($self, $pms, $full, $network) = @_;
  # Cached on the message, failures included, so a dead backend costs one
  # timeout per message and not one per rule.
  $pms->{drp_verdict} //=
    $self->_request('check', $full, $pms->{master_deadline}) || {};
  my $section = $pms->{drp_verdict}->{$network};
  return ref $section eq 'HASH' ? $section : undef;
}

# --- spamassassin --report / --revoke ----------------------------------------

sub plugin_report {
  my ($self, $options) = @_;
  return $self->_feedback('report', $options);
}

sub plugin_revoke {
  my ($self, $options) = @_;
  return $self->_feedback('revoke', $options);
}

sub _feedback {
  my ($self, $action, $options) = @_;
  my $reporter = $options->{$action};

  # gozer reports to all three networks or none, so an opt-out for one of them
  # has to stop the whole request.
  for my $network (qw(dcc razor pyzor)) {
    return if $reporter->{options}->{"dont_report_to_$network"};
  }

  my $result = $self->_request($action, $options->{text}) or return;
  my @accepted = grep { $result->{$_} } qw(dcc razor pyzor);
  if (!@accepted) {
    info("reporter: none of DCC, Razor and Pyzor accepted the $action");
    return;
  }
  info("reporter: $action accepted by " . join(', ', @accepted));
  $reporter->{"${action}_available"} = 1;
  $reporter->{"${action}_return"} = 1;
  return;
}

# --- HTTP --------------------------------------------------------------------

# POST the message to /$action. Returns the decoded JSON object, or undef after
# logging why there is none.
sub _request {
  my ($self, $action, $textref, $deadline) = @_;
  my $conf = $self->{main}->{conf};

  return if !$conf->{use_drp} || $self->{main}->{local_tests_only};

  my $size = length $$textref;
  if ($size == 0 || $size > $conf->{drp_max_size}) {
    dbg("drp: $action skipped, message is $size bytes");
    return;
  }

  my $timer_scope = $self->{main}->time_method("drp_$action");
  (my $url = $conf->{drp_url}) =~ s{/+\z}{};

  # No proxy from the environment and no redirects: the request carries the
  # message and the token, and both belong at drp_url only.
  my $http = HTTP::Tiny->new(
    timeout      => $conf->{drp_timeout},
    max_redirect => 0,
    max_size     => MAX_RESPONSE,
    verify_SSL   => 1,
    proxy        => undef,
    http_proxy   => undef,
    https_proxy  => undef,
  );

  # HTTP::Tiny's timeout restarts with every read, so a slow peer could hold the
  # scan open. This one bounds the whole exchange.
  my $response;
  my $timer = Mail::SpamAssassin::Timeout->new({
    secs     => $conf->{drp_timeout},
    deadline => $deadline,
  });
  my $err = $timer->run_and_catch(sub {
    $response = $http->request('POST', "$url/$action", {
      content => $$textref,
      headers => {
        'Content-Type' => 'message/rfc822',
        'X-DRP-Token'  => $conf->{drp_token},
      },
    });
  });

  if ($timer->timed_out()) {
    info("drp: $action timed out");
    return;
  }
  if ($err || !$response) {
    info("drp: $action failed: " . ($err || 'no response'));
    return;
  }
  if ($response->{status} != 200) {
    # 599 is HTTP::Tiny's own code for "never got an answer"; the reason is in
    # the content.
    my $why = $response->{status} == 599 ? $response->{content}
            : $response->{status} == 401 ? 'HTTP 401, check drp_token'
            :                              "HTTP $response->{status}";
    $why =~ s/\s+\z//;
    info("drp: $action failed: $why");
    return;
  }

  my $result = eval { JSON::PP->new->utf8->decode($response->{content}) };
  if (ref $result ne 'HASH') {
    info("drp: $action failed: backend did not return a JSON object");
    return;
  }
  dbg("drp: $action answer: $response->{content}");
  return $result;
}

1;
