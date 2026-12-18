use super::*;
use crate::{FlowTransfer, Limitation};

fn graph(source: &str) -> Flow {
    let file = crate::OpenOptions::new()
        .path(std::path::Path::new("client.pl"))
        .open(source.as_bytes());
    let flow = file.flow().unwrap().clone();
    assert!(
        !flow.limitations.contains(&Limitation::ParseError),
        "{flow:?}"
    );
    flow
}

/// The member and call targets that reach any argument of the last call to
/// `sink`, passing through `through`.
fn origins(flow: &Flow, sink: &str, through: &[&str]) -> Vec<String> {
    let models: Vec<FlowTransfer> = through
        .iter()
        .map(|call| FlowTransfer {
            call: (*call).into(),
            receiver: false,
            arguments: vec![0, 1, 2],
        })
        .collect();
    let call = flow
        .values
        .iter()
        .rfind(|v| v.kind == FlowKind::Call && v.target.as_deref() == Some(sink))
        .unwrap_or_else(|| panic!("no call to {sink}: {flow:?}"));
    let mut found: Vec<String> = call
        .inputs
        .iter()
        .flat_map(|input| flow.origins(*input, &models, 1000).values)
        .filter_map(|origin| flow.values[origin.value].target.clone())
        .collect();
    found.sort();
    found.dedup();
    found
}

fn reaches(source: &str, sink: &str, through: &[&str], origin: &str) -> bool {
    origins(&graph(source), sink, through)
        .iter()
        .any(|found| found == origin)
}

#[test]
fn environment_reads_are_named_members() {
    for source in [
        "send_it($ENV{TOKEN});",
        "send_it($ENV{'TOKEN'});",
        "my $t = $ENV{TOKEN}; send_it($t);",
        "my $t = $ENV{TOKEN} || ''; send_it(\"t=$t\");",
        "my $t = $ENV{TOKEN} // ''; my $b = 't=' . $t; send_it($b);",
        "my ($t, $u) = ($ENV{TOKEN}, 1); send_it($t);",
        "my $t = $ok ? $ENV{TOKEN} : 'none'; send_it($t);",
        "my $t; if ($ok) { $t = $ENV{TOKEN}; } else { $t = 1; } send_it($t);",
        "my $t = 1; $t = $ENV{TOKEN} if $ok; send_it($t);",
        "my %h; $h{t} = $ENV{TOKEN}; send_it(\\%h);",
        "my $h = {}; $h->{a}{t} = $ENV{TOKEN}; send_it($h);",
        "my @l; push @l, $ENV{TOKEN}; send_it(@l);",
        "my @l = @ENV{qw(TOKEN OTHER)}; send_it(@l);",
        "my $b = ''; $b .= $ENV{TOKEN}; send_it($b);",
        "send_it({ content => $ENV{TOKEN} });",
        "sub f { my $t = $ENV{TOKEN}; send_it($t); }",
    ] {
        assert!(reaches(source, "send_it", &[], "ENV.TOKEN"), "{source}");
    }
}

#[test]
fn unrelated_values_do_not_reach_a_call() {
    for source in [
        "my $t = $ENV{TOKEN}; send_it($u);",
        "my $t = $ENV{TOKEN}; $t = 'x'; send_it($t);",
        // Each sigil names its own variable.
        "my @t = ($ENV{TOKEN}); send_it($t);",
        "my %t = (a => $ENV{TOKEN}); send_it(@t);",
        "my $same = $ENV{TOKEN} eq 'x'; send_it($same);",
        "if ($ENV{TOKEN}) { send_it('on'); }",
        "send_it('$ENV{TOKEN}');",
    ] {
        assert!(!reaches(source, "send_it", &[], "ENV.TOKEN"), "{source}");
    }
}

#[test]
fn whole_environment_passes_through_list_operators() {
    for source in [
        "send_it(\\%ENV);",
        "my %s = map { $_ => $ENV{$_} } grep { /KEY/ } keys %ENV; send_it(\\%s);",
        "my $b = ''; for my $k (sort keys %ENV) { $b .= \"$k=$ENV{$k}\"; } send_it($b);",
        "my %s; $s{$_} = $ENV{$_} for qw(A B); send_it(\\%s);",
    ] {
        assert!(reaches(source, "send_it", &["keys"], "ENV"), "{source}");
    }
}

#[test]
fn request_fields_stay_separate() {
    let flow = graph(
        "my $h = { headers => { auth => $ENV{TOKEN} }, content => $ENV{BODY} }; send_it($h);",
    );
    let call = flow
        .values
        .iter()
        .find(|v| v.target.as_deref() == Some("send_it"))
        .unwrap();
    let content = flow.field_origins(call.inputs[0], "content", &[], 1000);
    let targets: Vec<_> = content
        .values
        .iter()
        .filter_map(|o| flow.values[o.value].target.as_deref())
        .collect();
    assert_eq!(targets, ["ENV.BODY"], "{flow:?}");
}

#[test]
fn file_contents_come_from_the_opened_path() {
    for source in [
        "open(my $fh, '<', $ENV{HOME}) or die; my $c = do { local $/; <$fh> }; send_it($c);",
        "open my $fh, '<', $ENV{HOME}; my @l = <$fh>; send_it(@l);",
        "open(FH, $ENV{HOME}); my $c = <FH>; send_it($c);",
        "open my $fh, '<', $ENV{HOME}; my $c; while (my $l = <$fh>) { $c .= $l; } send_it($c);",
        "open my $fh, '<', $ENV{HOME}; read($fh, my $c, 100); send_it($c);",
    ] {
        assert!(
            reaches(source, "send_it", &["readline", "open", "read"], "ENV.HOME"),
            "{source}"
        );
    }
}

#[test]
fn response_fields_keep_their_request() {
    let source = "my $res = HTTP::Tiny->new->get($url); my $code = $res->{content}; run_it($code);";
    let found = origins(&graph(source), "run_it", &[]);
    assert!(
        found.iter().any(|t| t == "$res.content") && found.iter().any(|t| t.ends_with(".get")),
        "{found:?}"
    );
}

#[test]
fn handle_writes_and_commands_are_calls() {
    let flow = graph("open my $out, '>', $p; print $out $ENV{TOKEN}; my $o = `id $ENV{USER}`;");
    let print = flow
        .values
        .iter()
        .find(|v| v.target.as_deref() == Some("print"))
        .unwrap();
    let receiver = &flow.values[print.receiver.unwrap()];
    assert_eq!(receiver.target.as_deref(), Some("open"), "{flow:?}");
    assert!(origins(&flow, "qx", &[]).iter().any(|t| t == "ENV.USER"));
}

#[test]
fn subroutine_arguments_are_parameters() {
    for source in [
        "sub f { my ($self, $t) = @_; send_it($t); }",
        "sub f { my $self = shift; my $t = shift; send_it($t); }",
        "sub f { my $self = shift; my ($t) = @_; send_it($t); }",
        "sub f { send_it($_[1]); }",
    ] {
        let flow = graph(source);
        let call = flow
            .values
            .iter()
            .find(|v| v.target.as_deref() == Some("send_it"))
            .unwrap();
        let function = flow.functions.values().next().unwrap();
        assert_eq!(function.parameters.len(), 2, "{source}: {flow:?}");
        assert_eq!(call.inputs[0], function.parameters[1], "{source}");
    }
}

#[test]
fn odd_perl_neither_panics_nor_resolves() {
    for source in [
        "my %h = (; $h{; @{; $$$x; <>; <<>>; eval; shift; @ENV{}; $ENV{}; push; open;",
        "$_[99999999999999999999]; sub f { $_[99999999]; $_[-1]; my (undef, $x) = @_; }",
        "print {*STDOUT} 1; { %$x, %$y }; my ($a, @b) = (1, 2, 3); qw(); qx(); \"\";",
        "(((((($x)))))) = 1; local ($a, $b); my $x = my $y = $ENV{A};",
    ] {
        let file = crate::OpenOptions::new()
            .path(std::path::Path::new("client.pl"))
            .open(source.as_bytes());
        let _ = file.flow();
    }
}

#[test]
fn operators_that_run_code_are_calls_of_their_operand() {
    for (source, sink) in [
        ("my $c = get_it($u); eval $c;", "eval"),
        ("eval(get_it($u)); die if $@;", "eval"),
        ("my $c = get_it($u); eval \"no strict; $c\";", "eval"),
        ("my $c; $c .= $_ for get_it($u); eval $c;", "eval"),
        ("my $f = get_it($u); do $f;", "do"),
        ("my $f = get_it($u); do \"$f\" or die;", "do"),
        ("my $f = get_it($u); require $f;", "require"),
        ("my $c = get_it($u); my $o = `$c`;", "qx"),
    ] {
        assert!(reaches(source, sink, &[], "get_it"), "{source}");
    }
}

#[test]
fn blocks_and_module_names_run_no_value() {
    for source in [
        "my $x = eval { get_it($u) }; send_it($x);",
        "my $x = do { local $/; <$fh> }; send_it($x);",
        "require Foo::Bar; send_it(1);",
        "require 5.010; eval; send_it(1);",
    ] {
        let flow = graph(source);
        assert!(
            !flow.values.iter().any(|v| v
                .target
                .as_deref()
                .is_some_and(|t| matches!(t, "eval" | "do" | "require"))),
            "{source}: {flow:?}"
        );
    }
    assert!(reaches(
        "my $x = eval { get_it($u) }; send_it($x);",
        "send_it",
        &[],
        "get_it"
    ));
}

#[test]
fn socket_reads_reach_what_is_evaluated() {
    for (source, origin) in [
        ("my $c; $s->recv($c, 4096); eval $c;", "$s.recv"),
        ("my $c = ''; while (<$s>) { $c .= $_ } eval $c;", "readline"),
        ("my $c = ''; $c .= $_ while <$s>; eval $c;", "readline"),
        ("my $c = join '', <$s>; eval $c;", "readline"),
        ("my $c; sysread($s, $c, 4096); eval $c;", "sysread"),
    ] {
        assert!(reaches(source, "eval", &["join"], origin), "{source}");
    }
}

/// Each `(target, arguments)` of the calls in `source`.
fn symbols(source: &str) -> Vec<(String, Vec<crate::Arg>)> {
    let file = crate::OpenOptions::new()
        .path(std::path::Path::new("client.pl"))
        .open(source.as_bytes());
    file.symbols()
        .iter()
        .filter_map(|symbol| match symbol {
            crate::Symbol::Call { target, args, .. } => Some((target.clone()?, args.clone())),
            _ => None,
        })
        .collect()
}

#[test]
fn operators_that_run_code_are_call_symbols() {
    let string = |value: &str| crate::Arg::String {
        value: value.into(),
    };
    for (source, target, arg) in [
        ("eval 'print 1';", "eval", string("print 1")),
        ("eval('print 1');", "eval", string("print 1")),
        ("do '/tmp/x.pl';", "do", string("/tmp/x.pl")),
        ("require '/tmp/x.pl';", "require", string("/tmp/x.pl")),
        ("my $o = `id -u`;", "qx", string("id -u")),
        ("my $o = qx{id -u};", "qx", string("id -u")),
        (
            "my $o = `id $user`;",
            "qx",
            crate::Arg::Template {
                value: "id $user".into(),
            },
        ),
    ] {
        assert_eq!(
            symbols(source),
            vec![(target.to_string(), vec![arg])],
            "{source}"
        );
    }
    for source in ["eval { 1 };", "do { 1 };", "require Foo::Bar;", "eval;"] {
        assert!(symbols(source).is_empty(), "{source}");
    }
}
