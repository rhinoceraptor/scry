/**
 * @file Tree-sitter grammar for scry, a dynamic tracer for Linux
 * @license MPL-2.0
 *
 * This follows scry's own parser (src/syntax in the scry repository). Two
 * things there depend on context, so they come from the external scanner in
 * src/scanner.c:
 *
 * - Probes such as `kprobe:vfs_*` or `uprobe:/bin/bash:readline` don't
 *   follow the rules for expressions, and are read as one token where an
 *   item can start.
 * - A predicate's closing `/` is the one followed by `{`, `->` or `with`;
 *   any other `/` in it is a division.
 */

/// <reference types="tree-sitter-cli/dsl" />
// @ts-check

// From loosest to tightest, as in src/syntax/parser.rs.
const PREC = {
  conditional: 0,
  or: 1,
  and: 2,
  bit_or: 3,
  bit_xor: 4,
  bit_and: 5,
  equality: 6,
  comparison: 7,
  shift: 8,
  additive: 9,
  multiplicative: 10,
  unary: 11,
  postfix: 12,
  map: 13,
};

const BINARY = [
  ['||', PREC.or],
  ['&&', PREC.and],
  ['|', PREC.bit_or],
  ['^', PREC.bit_xor],
  ['&', PREC.bit_and],
  ['==', PREC.equality],
  ['!=', PREC.equality],
  ['<', PREC.comparison],
  ['<=', PREC.comparison],
  ['>', PREC.comparison],
  ['>=', PREC.comparison],
  ['<<', PREC.shift],
  ['>>', PREC.shift],
  ['+', PREC.additive],
  ['-', PREC.additive],
  ['*', PREC.multiplicative],
  ['/', PREC.multiplicative],
  ['%', PREC.multiplicative],
];

const INTEGER_TYPES = ['u', 's', 'uint', 'int'].flatMap((prefix) =>
  ['8', '16', '32', '64'].map((bits) => prefix + bits),
);

module.exports = grammar({
  name: 'scry',

  word: ($) => $.identifier,

  extras: ($) => [/\s/, $.comment],

  externals: ($) => [
    $.probe,
    $._predicate_end,
    // Never valid in the grammar: the scanner sees it as valid only during
    // error recovery, and then reads nothing.
    $._error_sentinel,
  ],

  rules: {
    source_file: ($) => seq(optional($.shebang), repeat($._item)),

    shebang: (_) => token(seq('#!', /.*/)),

    _item: ($) =>
      choice($.probe_block, $.pair_declaration, $.probe_group, $.filter_declaration),

    probe_block: ($) =>
      seq(
        commaSep1(field('probe', $.probe)),
        optional(field('predicate', $.predicate)),
        field('body', $.block),
      ),

    predicate: ($) =>
      seq('/', field('condition', $._expression), alias($._predicate_end, '/')),

    // `pair [nested] NAME[KEY] = START [/PREDICATE/] [with { ... }] -> END`
    pair_declaration: ($) =>
      seq(
        'pair',
        choice(
          seq(field('nested', 'nested'), field('name', $.identifier)),
          field('name', $.identifier),
          // A pair may itself be called `nested`.
          field('name', alias('nested', $.identifier)),
        ),
        optional(field('key', $.key_list)),
        '=',
        field('start', $.pair_start),
        '->',
        field('end', $.pair_end),
      ),

    pair_start: ($) =>
      seq(
        field('probe', $.probe),
        optional(field('key', $.key_list)),
        optional(field('predicate', $.predicate)),
        optional(field('captures', $.captures)),
      ),

    pair_end: ($) => seq(field('probe', $.probe), optional(field('key', $.key_list))),

    captures: ($) =>
      seq(
        'with',
        '{',
        optional(
          seq(
            $.capture,
            repeat(seq(choice(',', ';'), $.capture)),
            optional(choice(',', ';')),
          ),
        ),
        '}',
      ),

    capture: ($) =>
      seq(field('name', $._field_identifier), '=', field('value', $._expression)),

    key_list: ($) => seq('[', commaSep1($._expression), ']'),

    probe_group: ($) =>
      seq('probeset', field('name', $.identifier), '=', commaSep1(field('probe', $.probe))),

    // The condition ends where the next item starts.
    filter_declaration: ($) =>
      seq(
        'filter',
        field('name', $.identifier),
        '=',
        field('condition', $._expression),
        optional(';'),
      ),

    // Statements other than `if` and `for` end with `;`, or the block's `}`.
    block: ($) =>
      seq(
        '{',
        repeat(choice(';', seq($._simple_statement, ';'), $._compound_statement)),
        optional($._simple_statement),
        '}',
      ),

    _simple_statement: ($) => choice($.assignment, $.break_statement, $.expression_statement),

    _compound_statement: ($) => choice($.if_statement, $.for_statement),

    assignment: ($) =>
      seq(
        field('left', choice($.map, $.variable, $.thread_variable)),
        field('operator', choice('=', '+=', '-=', '*=', '/=', '%=')),
        field('right', $._expression),
      ),

    expression_statement: ($) => $._expression,

    break_statement: (_) => seq('break', blank()),

    if_statement: ($) =>
      seq(
        'if',
        '(',
        field('condition', $._expression),
        ')',
        field('consequence', $.block),
        optional(seq('else', field('alternative', choice($.block, $.if_statement)))),
      ),

    for_statement: ($) =>
      seq(
        'for',
        field('variable', $.variable),
        'in',
        field('start', $._expression),
        '..',
        field('end', $._expression),
        field('body', $.block),
      ),

    _expression: ($) =>
      choice(
        $.conditional_expression,
        $.binary_expression,
        $.unary_expression,
        $.cast_expression,
        $.field_expression,
        $.element_expression,
        $.index_expression,
        $.call_expression,
        $.map,
        $.thread_variable,
        $.variable,
        $.identifier,
        $.integer,
        $.string,
        $.parenthesized_expression,
        $.tuple_expression,
      ),

    conditional_expression: ($) =>
      prec.right(
        PREC.conditional,
        seq(
          field('condition', $._expression),
          '?',
          field('consequence', $._expression),
          ':',
          field('alternative', $._expression),
        ),
      ),

    binary_expression: ($) =>
      choice(
        ...BINARY.map(([operator, precedence]) =>
          prec.left(
            precedence,
            seq(
              field('left', $._expression),
              // @ts-ignore
              field('operator', operator),
              field('right', $._expression),
            ),
          ),
        ),
      ),

    unary_expression: ($) =>
      prec(
        PREC.unary,
        seq(field('operator', choice('-', '!', '~')), field('operand', $._expression)),
      ),

    cast_expression: ($) =>
      prec(
        PREC.unary,
        seq(
          '(',
          field('type', choice($.integer_type, $.struct_pointer_type)),
          ')',
          field('operand', $._expression),
        ),
      ),

    integer_type: (_) => choice(...INTEGER_TYPES),

    struct_pointer_type: ($) => seq('struct', field('name', $.identifier), '*'),

    field_expression: ($) =>
      prec(
        PREC.postfix,
        seq(
          field('object', $._expression),
          choice('.', '->'),
          field('field', $._field_identifier),
        ),
      ),

    // `t.0`: an element of a tuple.
    element_expression: ($) =>
      prec(
        PREC.postfix,
        seq(field('tuple', $._expression), '.', field('index', $.integer)),
      ),

    index_expression: ($) =>
      prec(
        PREC.postfix,
        seq(field('object', $._expression), '[', commaSep1($._expression), ']'),
      ),

    call_expression: ($) =>
      seq(field('function', $.identifier), field('arguments', $.argument_list)),

    argument_list: ($) => seq('(', commaSep($._expression), ')'),

    // A map's key belongs to the map, not to an index after it.
    map: ($) =>
      choice(
        prec(PREC.map, seq(field('name', $.map_name), field('key', $.key_list))),
        prec(PREC.postfix, field('name', $.map_name)),
      ),

    map_name: (_) => /@([A-Za-z_][A-Za-z0-9_]*)?/,

    // `self->x`, a variable per thread.
    thread_variable: ($) => seq('self', '->', field('name', $._field_identifier)),

    // `$name`, or a script argument: `$1`, `$#`.
    variable: (_) => /\$(#|[A-Za-z0-9_]+)/,

    parenthesized_expression: ($) => seq('(', $._expression, ')'),

    tuple_expression: ($) => seq('(', $._expression, ',', commaSep1($._expression), ')'),

    identifier: (_) => /[A-Za-z_][A-Za-z0-9_]*/,

    // A name after `.` or `->`, or one a pair keeps: not a builtin even if it
    // is spelled like one, as in `args.pid`.
    _field_identifier: ($) => alias($.identifier, $.field_identifier),

    integer: (_) => token(choice(/0[xX][0-9a-fA-F_]+/, /[0-9][0-9_]*/)),

    string: ($) =>
      seq(
        '"',
        repeat(
          choice(
            $.string_content,
            alias(token.immediate('%'), $.string_content),
            $.escape_sequence,
            $.format_specifier,
          ),
        ),
        token.immediate('"'),
      ),

    string_content: (_) => token.immediate(/[^"\\%\n]+/),

    escape_sequence: (_) => token.immediate(/\\./),

    format_specifier: (_) =>
      token.immediate(/%[-0+ #@]*[0-9]*(\.[0-9]*)?(hh|h|ll|l|z)?[diuxXopscr%]/),

    comment: (_) =>
      token(choice(seq('//', /.*/), seq('/*', /[^*]*\*+([^/*][^*]*\*+)*/, '/'))),
  },
});

/**
 * @param {RuleOrLiteral} rule
 */
function commaSep1(rule) {
  return seq(rule, repeat(seq(',', rule)));
}

/**
 * @param {RuleOrLiteral} rule
 */
function commaSep(rule) {
  return optional(commaSep1(rule));
}
