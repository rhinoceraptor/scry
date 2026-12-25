" scry scripts: *.scry, or a file whose first line runs scry.
autocmd BufNewFile,BufRead *.scry setfiletype scry
autocmd BufNewFile,BufRead * if getline(1) =~# '^#!.*\<scry\>' | setfiletype scry | endif
