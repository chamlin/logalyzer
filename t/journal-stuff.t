use strict;
use warnings;
use Test::More;
use Logalyzer::ParseState;

my $state = Logalyzer::ParseState->new();
$state->{min_level_number} = $state->{levels}{$state->{min_level}};

sub check_event {
    my ($message, $expected) = @_;
    my $line = { line => "2024-11-03 17:29:45.104 Info: $message\n" };
    $state->classify_line({ current_line => $line });
    my @events = grep { /^(forest-state|journal-stuff|journaling)$/ }
                 map { $_->{classify} } @{$line->{events}};
    is_deeply(\@events, [$expected], $message);
}

check_event('Forest test-content-3 state changed from recovering to open', 'forest-state');
check_event('Forest Documents state changed from mounted to recovering', 'forest-state');
check_event('Forest Documents state changed from replaying to open', 'forest-state');
check_event('Forest Documents state changed from open to replaying', 'forest-state');
check_event('Forest Documents state changed from mounted to open', 'forest-state');
check_event('Forest Journal-1 state changed from recovering to open', 'forest-state');
check_event('Forest journal state changed from mounted to recovering', 'forest-state');
check_event('Forest RecoveryManager state changed from replaying to open', 'forest-state');
check_event('Forest Documents recovering from checkpoint', 'journal-stuff');
check_event('Forest Documents replaying transactions', 'journal-stuff');
check_event('Forest Documents replaying transactions after state changed from mounted to open', 'journal-stuff');
check_event('Creating journal Journal-1', 'journal-stuff');
check_event('Forest Documents journal frame took 1093 ms to journal (sem=0 disk=0 ja=0 dbrep=0 ld=1093)', 'journaling');

done_testing();
