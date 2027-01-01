#!/usr/bin/perl
# Prints whether needrestart would scan interpreters, from its own files.
#
# needrestart keeps its settings in a Perl hash, starts with the values that
# are built into the program and then evaluates its configuration file. The
# packaged file evaluates /etc/needrestart/conf.d/*.conf in the end. This does
# the same and stops there: nothing is scanned.
use strict;
use warnings;

sub slurp {
    my ($file) = @_;
    open(my $fh, '<', $file) or die "$file: $!\n";
    local $/;
    return scalar <$fh>;
}

my $program = '/usr/sbin/needrestart';
my $main    = $ARGV[0] // '/etc/needrestart/needrestart.conf';

my @built_in = slurp($program) =~ /^\s*interpscan\s*=>\s*(\d+),/mg;
die "no built-in value of interpscan in $program\n" unless @built_in == 1;

# Names that the packaged file uses. needrestart declares them as well.
our %nrconf = (verbosity => 1, interpscan => $built_in[0]);
our $LOGPREF = '[main]';
{
    no strict;
    no warnings;
    eval slurp($main);
    die "$main: $@" if $@;
}
print "built-in $built_in[0], effective ", ($nrconf{interpscan} ? 'on' : 'off'), "\n";
