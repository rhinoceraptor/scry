# The tree-sitter grammar: the committed parser matches grammar.js, its tests
# pass, and it parses every example without an error.
{
  perSystem =
    { pkgs, ... }:
    {
      checks.tree-sitter =
        pkgs.runCommandCC "scry-tree-sitter"
          {
            nativeBuildInputs = [
              pkgs.tree-sitter
              pkgs.nodejs
            ];
          }
          ''
            export HOME=$TMPDIR
            cp -r ${../../editors/tree-sitter-scry} grammar
            chmod -R u+w grammar
            cd grammar
            tree-sitter generate
            for file in parser.c grammar.json node-types.json; do
              if ! cmp -s src/$file ${../../editors/tree-sitter-scry/src}/$file; then
                echo "src/$file is out of date: run tree-sitter generate" >&2
                exit 1
              fi
            done
            tree-sitter test
            tree-sitter parse --quiet ${../../examples}/*.scry ${../../examples}/tools/*.scry
            touch $out
          '';
    };
}
