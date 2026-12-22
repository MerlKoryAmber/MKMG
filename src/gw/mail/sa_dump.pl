# Prints the rules of a SpamAssassin rule set as the program itself understands them (conditions, plugins
# and overrides applied): NAME <tab> SCORE <tab> DESCRIPTION. Used by gw.mail.sa_rules (ADR-0022).
#   perl sa_dump.pl RULES_DIR SITE_DIR
use strict;
use warnings;
use Mail::SpamAssassin;

my ($rules, $site) = @ARGV;
my $sa = Mail::SpamAssassin->new({
    rules_filename => $rules, site_rules_filename => $site, userprefs_filename => '/dev/null',
    dont_copy_prefs => 1, local_tests_only => 0,
});
$sa->init(0);
my $conf = $sa->{conf};
my $scores = $conf->{scoreset}[1];    # network tests on, Bayes off: as the gateway runs it
binmode(STDOUT);
for my $name (sort keys %$scores) {
    next if $name =~ /^(?:__|T_)/;    # parts of other rules: they carry no score of their own
    next unless exists $conf->{test_types}{$name} || exists $conf->{descriptions}{$name};
    my $text = $conf->{descriptions}{$name} // '';
    $text =~ s/[\t\r\n]+/ /g;
    printf "%s\t%s\t%s\n", $name, 0 + $scores->{$name}, $text;
}
