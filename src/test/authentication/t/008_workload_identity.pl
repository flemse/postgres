
# Copyright (c) 2024-2026, PostgreSQL Global Development Group

# End-to-end tests for workload identity authentication.
#
# The test starts an oidc-mock-issuer process, issues JWTs via its /token
# endpoint, and verifies that PostgreSQL's workload_identity auth method
# accepts and rejects connections as expected.
#
# Prerequisites:
#   The oidc-mock-issuer binary must be available.  The test looks in order:
#     1. $OIDC_MOCK_ISSUER environment variable
#     2. <repo-root>/oidc-mock-issuer
#   If neither is found the test attempts to download the correct release
#   binary from https://github.com/flemse/oidc-mock-issuer automatically.
#   Set $OIDC_MOCK_ISSUER_SKIP_DOWNLOAD=1 to disable auto-download and
#   instead skip the test when the binary is absent.
#
# This test can only run with Unix-domain sockets.

use strict;
use warnings FATAL => 'all';

use Cwd        qw(abs_path);
use File::Spec ();
use FindBin    ();
use HTTP::Tiny ();
use JSON::PP   qw(encode_json decode_json);
use POSIX      qw(SIGTERM);
use Time::HiRes qw(sleep);

use PostgreSQL::Test::Cluster;
use PostgreSQL::Test::Utils;
use Test::More;

# Portable JSON boolean constants.
my $JSON_TRUE  = JSON::PP::true;
my $JSON_FALSE = JSON::PP::false;

if (!$use_unix_sockets)
{
	plan skip_all =>
	  "authentication tests cannot run without Unix-domain sockets";
}

# ---------------------------------------------------------------------------
# Locate (or download) oidc-mock-issuer
# ---------------------------------------------------------------------------

# The test file lives at src/test/authentication/t/; the repository root is
# four directories up.
my $repo_root =
  abs_path(File::Spec->catdir($FindBin::Bin, '..', '..', '..', '..'));

my $mock_issuer =
  $ENV{OIDC_MOCK_ISSUER}
  // File::Spec->catfile($repo_root, 'oidc-mock-issuer');

unless (-x $mock_issuer)
{
	if ($ENV{OIDC_MOCK_ISSUER_SKIP_DOWNLOAD})
	{
		plan skip_all =>
		  "oidc-mock-issuer not found at $mock_issuer. "
		  . "Set OIDC_MOCK_ISSUER to its path or place it in the repo root.";
	}

	# Auto-download the appropriate release binary from GitHub.
	my $os   = `uname -s`; chomp $os;
	my $arch = `uname -m`; chomp $arch;
	my $platform =
	    ($os eq 'Darwin' && $arch eq 'arm64') ? 'darwin-arm64'
	  : ($os eq 'Darwin')                     ? 'darwin-amd64'
	  : ($os eq 'Linux' && $arch eq 'arm64')  ? 'linux-arm64'
	  :                                         'linux-amd64';

	my $url =
	    "https://github.com/flemse/oidc-mock-issuer/releases/download/"
	  . "v0.0.3/oidc-mock-issuer-$platform";

	note "oidc-mock-issuer not found; downloading $platform build from GitHub...";

	my $resp = HTTP::Tiny->new(timeout => 30)->get($url);
	unless ($resp->{success})
	{
		plan skip_all =>
		    "oidc-mock-issuer not found and auto-download failed "
		  . "(HTTP $resp->{status}).  "
		  . "Download from $url and set OIDC_MOCK_ISSUER.";
	}

	open(my $fh, '>', $mock_issuer)
	  or plan skip_all => "Cannot write oidc-mock-issuer to $mock_issuer: $!";
	binmode $fh;
	print $fh $resp->{content};
	close $fh;
	chmod 0755, $mock_issuer
	  or plan skip_all => "Cannot chmod $mock_issuer: $!";
}

unless (-x $mock_issuer)
{
	plan skip_all => "oidc-mock-issuer is not executable at $mock_issuer";
}

# ---------------------------------------------------------------------------
# Start the mock OIDC issuer
# ---------------------------------------------------------------------------

my $mock_port  = 18765;
my $issuer_url = "http://localhost:$mock_port";

my $mock_pid = fork();
die "fork failed: $!" unless defined $mock_pid;

if ($mock_pid == 0)
{
	# Child: exec the mock issuer and never return.
	exec $mock_issuer, '--port', "$mock_port", '--issuer', $issuer_url
	  or POSIX::_exit(1);
}

# Terminate the mock issuer when the test process exits.
END
{
	if ($mock_pid)
	{
		kill SIGTERM, $mock_pid;
		waitpid($mock_pid, 0);
		$mock_pid = undef;
	}
}

# Wait up to 10 seconds for the server to become ready.
my $http  = HTTP::Tiny->new(timeout => 2);
my $ready = 0;
for (1 .. 50)
{
	my $r = $http->get("$issuer_url/.well-known/openid-configuration");
	if ($r->{success}) { $ready = 1; last; }
	sleep(0.2);
}

unless ($ready)
{
	plan skip_all => "oidc-mock-issuer did not become ready within 10 s";
}

note "Mock OIDC issuer is ready at $issuer_url";

# ---------------------------------------------------------------------------
# Helper: issue a JWT via the mock issuer's /token endpoint
# ---------------------------------------------------------------------------

sub issue_token
{
	my ($body_ref) = @_;
	my $resp = $http->request(
		'POST',
		"$issuer_url/token",
		{
			headers => { 'Content-Type' => 'application/json' },
			content => encode_json($body_ref),
		});
	die "Token request failed: HTTP $resp->{status}\n$resp->{content}\n"
	  unless $resp->{success};
	my $data = decode_json($resp->{content});
	return $data->{access_token}
	  // die "Response had no access_token field\n";
}

# Test-data constants.
my $audience  = 'test-audience';
my $subregex  = 'system:serviceaccount:default:.*';
my $valid_sub = 'system:serviceaccount:default:mysa';

# Issue all tokens up-front so the mock issuer only needs to run during setup.
my $valid_jwt = issue_token(
	{
		valid  => $JSON_TRUE,
		claims => { sub => $valid_sub, aud => $audience }
	});

my $expired_jwt = issue_token(
	{
		valid  => $JSON_TRUE,
		claims =>
		  { sub => $valid_sub, aud => $audience, exp => (time() - 3600) + 0 }
	});

my $bad_aud_jwt = issue_token(
	{
		valid  => $JSON_TRUE,
		claims => { sub => $valid_sub, aud => 'wrong-audience' }
	});

# valid:false produces a static string that is not a valid JWT signature.
my $bad_sig_jwt = issue_token({ valid => $JSON_FALSE });

my $bad_sub_jwt = issue_token(
	{
		valid  => $JSON_TRUE,
		claims => { sub => 'bad-subject', aud => $audience }
	});

# ---------------------------------------------------------------------------
# Set up the PostgreSQL cluster
# ---------------------------------------------------------------------------

my $node = PostgreSQL::Test::Cluster->new('wid_primary');
$node->init;

# log_connections = on   → logs authentication events (method=workload_identity)
# log_min_messages = debug2 → required for connect_fails log_like checks to
#                             observe the backend exit event reliably.
$node->append_conf(
	'postgresql.conf',
	"log_connections = on\n" . "log_min_messages = debug2\n");

$node->start;

# Create test roles before touching pg_hba.conf (admin still uses trust here).
$node->safe_psql('postgres', "CREATE ROLE regress_wid_user LOGIN");
$node->safe_psql('postgres', "CREATE ROLE regress_wid_nocfg LOGIN");

# Register a workload identity entry for regress_wid_user only; deliberately
# leave regress_wid_nocfg unconfigured to test that case.
$node->safe_psql(
	'postgres',
	qq{SELECT pg_create_workload_identity(
		'regress_wid_user',
		'$subregex',
		'$issuer_url',
		'$audience'
	);});

# Replace pg_hba.conf so that:
#   • postgres (superuser) still uses trust for the test-harness admin connections
#   • our test roles use workload_identity
{
	my $hba_path = $node->data_dir . '/pg_hba.conf';
	open(my $hba, '>', $hba_path) or die "Cannot write $hba_path: $!";
	print $hba "# Generated by 008_workload_identity.pl\n";
	print $hba "local all postgres                trust\n";
	print $hba "local all regress_wid_user        workload_identity\n";
	print $hba "local all regress_wid_nocfg       workload_identity\n";
	close $hba;
}
$node->reload;

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

# connect_wid_ok($jwt, $user, $test_name, %params)
#   Attempt a connection with $jwt as PGPASSWORD, expecting success.
sub connect_wid_ok
{
	local $Test::Builder::Level = $Test::Builder::Level + 1;
	my ($jwt, $user, $test_name, %params) = @_;
	local $ENV{PGPASSWORD} = $jwt;
	$node->connect_ok("user=$user dbname=postgres", $test_name, %params);
}

# connect_wid_fails($jwt, $user, $test_name, %params)
#   Attempt a connection with $jwt as PGPASSWORD, expecting failure.
sub connect_wid_fails
{
	local $Test::Builder::Level = $Test::Builder::Level + 1;
	my ($jwt, $user, $test_name, %params) = @_;
	local $ENV{PGPASSWORD} = $jwt;
	$node->connect_fails("user=$user dbname=postgres", $test_name, %params);
}

# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

# 1. Valid JWT → authentication succeeds.
connect_wid_ok(
	$valid_jwt,
	'regress_wid_user',
	'valid JWT authenticates successfully',
	log_like => [
		qr/connection authenticated: user="regress_wid_user" method=workload_identity/
	]);

# 2. Expired JWT → authentication fails.
connect_wid_fails(
	$expired_jwt,
	'regress_wid_user',
	'expired JWT is rejected',
	log_like => [
		qr/Workload identity token validation failed for user "regress_wid_user"/
	]);

# 3. JWT with wrong audience → authentication fails.
connect_wid_fails(
	$bad_aud_jwt,
	'regress_wid_user',
	'JWT with wrong audience is rejected',
	log_like => [
		qr/Workload identity token validation failed for user "regress_wid_user"/
	]);

# 4. JWT with invalid signature → authentication fails.
connect_wid_fails(
	$bad_sig_jwt,
	'regress_wid_user',
	'JWT with bad signature is rejected',
	log_like => [
		qr/Workload identity token validation failed for user "regress_wid_user"/
	]);

# 5. JWT whose subject does not match the configured subregex → fails.
connect_wid_fails(
	$bad_sub_jwt,
	'regress_wid_user',
	'JWT with non-matching subject is rejected',
	log_like => [
		qr/Workload identity token validation failed for user "regress_wid_user"/
	]);

# 6. User has no row in pg_workload_identities → authentication fails.
connect_wid_fails(
	$valid_jwt,
	'regress_wid_nocfg',
	'user without workload identity config is rejected',
	log_like => [
		qr/No workload identity configuration found for user "regress_wid_nocfg"/
	]);

done_testing();
