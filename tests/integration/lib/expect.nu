# Assertions. Each fails with a message that says what was expected and
# shows what was found, indented, since that is all a failing test leaves.

def indent []: string -> string {
    lines | each { |line| $"    ($line)" } | str join "\n"
}

def show []: any -> string {
    let value = $in
    if ($value | describe) == "string" { $value } else { $value | to nuon --indent 2 }
}

export def fail [message: string] {
    error make --unspanned {msg: $message}
}

# Skips the test, for a reason such as a kernel without the feature.
export def skip [reason: string] {
    error make --unspanned {msg: $"SKIP: ($reason)"}
}

export def equal [actual: any, expected: any, what: string = "the value"] {
    if $actual != $expected {
        fail $"($what) should be:\n($expected | show | indent)\nbut is:\n($actual | show | indent)"
    }
}

export def that [condition: bool, what: string] {
    if not $condition { fail $what }
}

export def contains [text: string, needle: string, what: string = "the output"] {
    if not ($text | str contains $needle) {
        fail $"($what) doesn't say \"($needle)\":\n($text | indent)"
    }
}

export def lacks [text: string, needle: string, what: string = "the output"] {
    if ($text | str contains $needle) {
        fail $"($what) says \"($needle)\", but shouldn't:\n($text | indent)"
    }
}

export def matches [text: string, pattern: string, what: string = "the output"] {
    if not ($text =~ $pattern) {
        fail $"($what) doesn't match /($pattern)/:\n($text | indent)"
    }
}

# A run that exited 0.
export def ok [result: record, what: string = "creeprs"] {
    if $result.exit_code != 0 {
        fail $"($what) failed \(exit ($result.exit_code)\):\n($result.stdout)($result.stderr | indent)"
    }
}

# A run that failed.
export def failed [result: record, what: string = "creeprs"] {
    if $result.exit_code == 0 {
        fail $"($what) should have failed, but exited 0:\n($result.stdout)($result.stderr | indent)"
    }
}
