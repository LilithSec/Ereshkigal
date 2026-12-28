#!perl
# what the modules log under and as, by way of Log::Drek
use 5.006;
use strict;
use warnings;
use Test::More;

use Ereshkigal      ();
use Ereshkigal::Kur ();

my @opened;
my @logged;
{
	no warnings 'redefine';
	*Log::Drek::openlog  = sub { @opened = @_; $Sys::Syslog::facility = $_[2]; return 1; };
	*Log::Drek::syslog   = sub { push( @logged, [@_] ); return 1; };
	*Log::Drek::closelog = sub { return 1; };
}

Ereshkigal::log_drek( 'info', 'hello' );
is_deeply( \@opened, [ 'ereshkigal', 'cons,pid', 'daemon' ], 'the manager logs as ereshkigal' );
is_deeply( pop(@logged), [ 'info', '%s', 'hello' ], 'the message as it is' );

Ereshkigal::Kur::log_drek( 'err', 'broke', undef, 'kur-foo' );
is_deeply( \@opened, [ 'kur-foo', 'cons,pid', 'daemon' ], 'a kur logs by its own name' );
is_deeply( pop(@logged), [ 'err', '%s', 'broke' ], 'at the level given' );

Ereshkigal::Kur::log_drek( 'info', 'hello' );
is( $opened[0], 'ereshkigal', 'and as ereshkigal when it gives none' );

done_testing;
