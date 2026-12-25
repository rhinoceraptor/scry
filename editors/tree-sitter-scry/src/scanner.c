// External scanner for the scry grammar: probes, and a predicate's closing
// `/`. Both follow the rules in scry's own lexer and parser (src/syntax/lexer.rs
// and src/syntax/parser.rs in the scry repository). It keeps no state.

#include "tree_sitter/parser.h"

#include <stdbool.h>
#include <string.h>

enum TokenType {
  PROBE,
  PREDICATE_END,
  ERROR_SENTINEL,
};

void *tree_sitter_scry_external_scanner_create(void) { return NULL; }

void tree_sitter_scry_external_scanner_destroy(void *payload) { (void)payload; }

unsigned tree_sitter_scry_external_scanner_serialize(void *payload, char *buffer) {
  (void)payload;
  (void)buffer;
  return 0;
}

void tree_sitter_scry_external_scanner_deserialize(void *payload, const char *buffer,
                                                   unsigned length) {
  (void)payload;
  (void)buffer;
  (void)length;
}

static bool is_space(int32_t c) {
  return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}

static bool is_ident_start(int32_t c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

static bool is_ident_continue(int32_t c) {
  return is_ident_start(c) || (c >= '0' && c <= '9');
}

// Identifiers plus `:` between parts, `*` and `?` for wildcards, `.` for names
// like `foo.isra.0`, and `+`/`-` for offsets like `+0x10`.
static bool is_probe_char(int32_t c) {
  return is_ident_continue(c) || c == ':' || c == '.' || c == '*' || c == '?' ||
         c == '+' || c == '-';
}

// Words that start an item but aren't probes. The grammar reads them itself.
static const char *const ITEM_KEYWORDS[] = {"pair", "probeset", "filter"};

// Probes whose second part is a file's path, which may hold `/`.
static const char *const USER_PROBES[] = {"uprobe:", "uretprobe:", "usdt:"};

#define LENGTH(array) (sizeof(array) / sizeof((array)[0]))

static bool in_list(const char *text, const char *const *list, size_t length) {
  for (size_t i = 0; i < length; i++) {
    if (strcmp(text, list[i]) == 0) {
      return true;
    }
  }
  return false;
}

// Reads a probe such as `tracepoint:raw_syscalls:sys_enter`, `NAME:end` or a
// group's name. It ends before `->`, as in `kprobe:a->kretprobe:a`, and at the
// first character that can't be in a probe. Only a word can start one, so a
// filter's condition still continues onto the next line with an operator.
static bool scan_probe(TSLexer *lexer) {
  if (!is_ident_start(lexer->lookahead)) {
    return false;
  }
  // The start of the probe, enough to compare with the keywords and the user
  // probe kinds. The rest isn't kept.
  char start[16];
  size_t length = 0;
  for (;;) {
    int32_t c = lexer->lookahead;
    if (c == '-') {
      // `-` can be in a probe, but `->` ends it. Mark the end before the
      // `-` in case `>` follows.
      lexer->mark_end(lexer);
      lexer->advance(lexer, false);
      if (lexer->lookahead == '>') {
        goto done;
      }
    } else if (is_probe_char(c)) {
      lexer->advance(lexer, false);
    } else {
      break;
    }
    if (length < sizeof(start) - 1) {
      start[length++] = (char)c;
    }
  }
  lexer->mark_end(lexer);
  start[length] = '\0';

  // A user probe names a file, so it continues with `/` straight after its
  // kind: `uprobe:/bin/bash:readline`.
  if (lexer->lookahead == '/' && in_list(start, USER_PROBES, LENGTH(USER_PROBES))) {
    while (is_probe_char(lexer->lookahead) || lexer->lookahead == '/') {
      lexer->advance(lexer, false);
    }
    lexer->mark_end(lexer);
  }

done:
  if (in_list(start, ITEM_KEYWORDS, LENGTH(ITEM_KEYWORDS))) {
    return false;
  }
  lexer->result_symbol = PROBE;
  return true;
}

// Skips whitespace and comments after the `/`, without making them part of
// the token. Returns false at a comment that never ends.
static bool skip_trivia(TSLexer *lexer) {
  for (;;) {
    if (is_space(lexer->lookahead)) {
      lexer->advance(lexer, false);
    } else if (lexer->lookahead == '/') {
      lexer->advance(lexer, false);
      if (lexer->lookahead == '/') {
        while (lexer->lookahead != '\n' && !lexer->eof(lexer)) {
          lexer->advance(lexer, false);
        }
      } else if (lexer->lookahead == '*') {
        lexer->advance(lexer, false);
        for (;;) {
          if (lexer->eof(lexer)) {
            return false;
          }
          int32_t c = lexer->lookahead;
          lexer->advance(lexer, false);
          if (c == '*' && lexer->lookahead == '/') {
            lexer->advance(lexer, false);
            break;
          }
        }
      } else {
        // A lone `/`: not trivia, and not what may follow a predicate.
        return false;
      }
    } else {
      return true;
    }
  }
}

// A `/` in a predicate ends it when `{`, `->` or the word `with` follows, as
// in `/pid != 1/ {`. Any other `/` there is a division.
static bool scan_predicate_end(TSLexer *lexer) {
  if (lexer->lookahead != '/') {
    return false;
  }
  lexer->advance(lexer, false);
  // `//` and `/*` start comments.
  if (lexer->lookahead == '/' || lexer->lookahead == '*') {
    return false;
  }
  lexer->mark_end(lexer);
  if (!skip_trivia(lexer)) {
    return false;
  }
  switch (lexer->lookahead) {
  case '{':
    break;
  case '-':
    lexer->advance(lexer, false);
    if (lexer->lookahead != '>') {
      return false;
    }
    break;
  case 'w':
    for (const char *rest = "with"; *rest; rest++) {
      if (lexer->lookahead != *rest) {
        return false;
      }
      lexer->advance(lexer, false);
    }
    if (is_ident_continue(lexer->lookahead)) {
      return false;
    }
    break;
  default:
    return false;
  }
  lexer->result_symbol = PREDICATE_END;
  return true;
}

bool tree_sitter_scry_external_scanner_scan(void *payload, TSLexer *lexer,
                                            const bool *valid_symbols) {
  (void)payload;
  if (valid_symbols[ERROR_SENTINEL]) {
    return false;
  }
  while (is_space(lexer->lookahead)) {
    lexer->advance(lexer, true);
  }
  if (valid_symbols[PREDICATE_END] && lexer->lookahead == '/') {
    return scan_predicate_end(lexer);
  }
  if (valid_symbols[PROBE]) {
    return scan_probe(lexer);
  }
  return false;
}
