" Vim syntax file
" Language: scry, a dynamic tracer for Linux
" Maintainer: the scry authors
"
" The word lists below are checked against scry's type checker by a unit
" test (src/types/tests.rs), so a new builtin or function fails the build
" until it is added here.

if exists("b:current_syntax")
  finish
endif

let s:cpo_save = &cpo
set cpo&vim

syn case match

" Comments, and a `#!` line at the very start.
syn keyword scryTodo contained TODO FIXME XXX NOTE
syn match scryComment "//.*$" contains=scryTodo,@Spell
syn region scryComment start="/\*" end="\*/" contains=scryTodo,@Spell
syn match scryShebang "\%^#!.*$"

" Probes. User probes name a file, so they can hold `/`; others can't,
" since a `/` after them starts a predicate. `NAME:end` is a pair's end.
syn match scryProbe "\<\%(tracepoint\|kprobe\|kretprobe\|fentry\|fexit\|profile\|interval\):[[:alnum:]_:.*?+-]*"
syn match scryProbe "\<\%(uprobe\|uretprobe\|usdt\):[[:alnum:]_:./*?+-]*"
syn keyword scryProbe BEGIN END
syn match scryProbe "\<\h\w*:end\>"

" Declarations and statements.
syn keyword scryDeclaration pair nested with probeset filter
syn keyword scryConditional if else
syn keyword scryRepeat for in break
syn keyword scryStructure struct
syn match scrySelf "\<self\ze\s*->"

" Builtins, as values.
syn keyword scryBuiltin pid tid uid gid username comm cpu cgroup nsecs elapsed
syn keyword scryBuiltin func probe kstack ustack args retval curtask ppid

" Functions, where a call follows.
syn match scryFunction "\<\%(count\|sum\|min\|max\|avg\|stats\|hist\|lhist\|llhist\)\ze\s*("
syn match scryFunction "\<\%(printf\|print\|printa\|clear\|zero\|trunc\|normalize\|delete\|exit\)\ze\s*("
syn match scryFunction "\<\%(str\|buf\|ntop\|user_field\|kglobal\|syscall\|usym\|join\|strftime\|strncmp\|len\|has_key\|open\)\ze\s*("

" Integer types, for casts such as `(u32)x`.
syn match scryType "\<\%(u\|s\|uint\|int\)\%(8\|16\|32\|64\)\>"

" Maps (`@name`, or `@` alone), scratch variables and script arguments.
syn match scryMap "@\%(\h\w*\)\="
syn match scryVariable "\$\%(\h\w*\|\d\+\)"

" Numbers: decimal or hex, with `_` between digits.
syn match scryNumber "\<\d[0-9_]*\>"
syn match scryNumber "\<0[xX][0-9a-fA-F_]\+\>"

" Strings, with their escapes and printf conversions.
syn region scryString start=+"+ skip=+\\.+ end=+"+ contains=scryEscape,scryFormat
syn match scryEscape contained +\\[nrt0\\"]+
syn match scryFormat contained "%[-+ #0@]*\d*\%(\.\d\+\)\=[diuxXopscr%]"

hi def link scryTodo        Todo
hi def link scryComment     Comment
hi def link scryShebang     PreProc
hi def link scryProbe       PreProc
hi def link scryDeclaration Keyword
hi def link scryConditional Conditional
hi def link scryRepeat      Repeat
hi def link scryStructure   Structure
hi def link scrySelf        Special
hi def link scryBuiltin     Special
hi def link scryFunction    Function
hi def link scryType        Type
hi def link scryMap         Identifier
hi def link scryVariable    Identifier
hi def link scryNumber      Number
hi def link scryString      String
hi def link scryEscape      SpecialChar
hi def link scryFormat      SpecialChar

let b:current_syntax = "scry"

let &cpo = s:cpo_save
unlet s:cpo_save
