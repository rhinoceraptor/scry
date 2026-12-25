; Highlights for scry. Capture names follow nvim-treesitter's.
;
; No two patterns capture the same node, so the result doesn't depend on
; whether an editor lets the first or the last match win.
;
; The name lists are checked against scry's type checker by a unit test
; (src/types/tests.rs), so a new builtin or function fails the build until
; it is added here.

(comment) @comment @spell

(shebang) @keyword.directive

; Probes, and probe groups used as probes.
(probe) @keyword.directive

[
  "pair"
  "nested"
  "with"
  "probeset"
  "filter"
] @keyword

[
  "if"
  "else"
] @keyword.conditional

[
  "for"
  "in"
  "break"
] @keyword.repeat

"struct" @keyword.type

; Names declared for a pair, a probe group or a filter.
(pair_declaration
  name: (identifier) @constant)

(probe_group
  name: (identifier) @constant)

(filter_declaration
  name: (identifier) @constant)

; Builtins, as values.
((identifier) @variable.builtin
  (#any-of? @variable.builtin
    "pid" "tid" "uid" "gid" "username" "comm" "cpu" "cgroup" "nsecs" "elapsed"
    "func" "probe" "kstack" "ustack" "args" "retval" "curtask" "ppid"))

"self" @variable.builtin

; Functions. A name that isn't one of these is a mistake, so it is left
; plain.
(call_expression
  function: (identifier) @function.builtin
  (#any-of? @function.builtin
    "count" "sum" "min" "max" "avg" "stats" "hist" "lhist" "llhist"
    "printf" "print" "printa" "clear" "zero" "trunc" "normalize" "delete" "exit"
    "str" "buf" "ntop" "user_field" "kglobal" "syscall" "usym" "join" "strftime" "strncmp" "len" "has_key" "open"))

(field_identifier) @property

(integer_type) @type.builtin

(struct_pointer_type
  name: (identifier) @type)

; Maps, scratch variables and script arguments (`$1`, `$#`).
(map_name) @variable

((variable) @variable.parameter
  (#match? @variable.parameter "^[$]([0-9]+|#)$"))

((variable) @variable
  (#not-match? @variable "^[$]([0-9]+|#)$"))

(integer) @number

(string) @string

(escape_sequence) @string.escape

(format_specifier) @string.special

(binary_expression
  operator: _ @operator)

(unary_expression
  operator: _ @operator)

(assignment
  operator: _ @operator)

(conditional_expression
  [
    "?"
    ":"
  ] @operator)

(for_statement
  ".." @operator)

(pair_declaration
  [
    "="
    "->"
  ] @operator)

(probe_group
  "=" @operator)

(filter_declaration
  "=" @operator)

(capture
  "=" @operator)

; The slashes around a predicate.
(predicate
  "/" @punctuation.special)

(field_expression
  [
    "."
    "->"
  ] @punctuation.delimiter)

(thread_variable
  "->" @punctuation.delimiter)

(struct_pointer_type
  "*" @punctuation.delimiter)

[
  ","
  ";"
] @punctuation.delimiter

[
  "("
  ")"
  "["
  "]"
  "{"
  "}"
] @punctuation.bracket
