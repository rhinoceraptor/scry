# The Lima test VMs: finding them, running commands on them, copying files
# in, and changing them for a test in a way that is always undone.

# Quotes a string for a POSIX shell.
export def quote [text: string]: nothing -> string {
    let escaped = $text | str replace --all "'" "'\\''"
    $"'($escaped)'"
}

# The VM `scry-NAME`, which must exist and be running.
export def find [name: string]: nothing -> record {
    let full = $"scry-($name)"
    let found = ^limactl list --json | lines | each { from json } | where name == $full
    if ($found | is-empty) {
        error make {msg: $"there is no Lima VM ($full): create it with `just vm-create ($name)`"}
    }
    let vm = $found | first
    if $vm.status != "Running" {
        error make {msg: $"($full) is ($vm.status | str lowercase): start it with `just vm-start ($name)`"}
    }
    let found = {
        name: $name
        lima: $full
        arch: $vm.arch
        host: $"lima-($full)"
        ssh_config: ($vm.dir | path join ssh.config)
    }
    # The kernel's version, and whether it has `bpf_loop` (5.17), which
    # lets loops run longer.
    let version = out $found "uname -r" | split row '.'
    let kernel = [($version.0 | into int) ($version.1 | into int)]
    $found | insert kernel $kernel | insert bpf_loop ($kernel.0 > 5 or ($kernel.0 == 5 and $kernel.1 >= 17))
}

# Runs shell code on the VM as the Lima user, over SSH (Lima's config keeps
# a master connection open, so this is quick). Gives stdout, stderr and the
# exit code.
export def sh [vm: record, code: string]: nothing -> record {
    ^ssh -F $vm.ssh_config $vm.host -- $code | complete
}

# Like `sh`, but each argument is quoted: `vm cmd $vm sudo ls /`.
export def --wrapped cmd [vm: record, ...args: string]: nothing -> record {
    sh $vm ($args | each { |arg| quote $arg } | str join ' ')
}

# Runs shell code on the VM and gives its output, failing if it fails.
export def out [vm: record, code: string]: nothing -> string {
    let result = sh $vm $code
    if $result.exit_code != 0 {
        error make {msg: $"on ($vm.lima): `($code)` failed \(($result.exit_code)\): ($result.stderr | str trim)"}
    }
    $result.stdout
}

# Copies a local file to `to` on the VM, replacing what is there. Files
# from the nix store are read-only, so the old copy is removed first.
export def copy [vm: record, from: path, to: string] {
    out $vm $"rm -f (quote $to)" | ignore
    ^limactl copy $from $"($vm.lima):($to)"
}

# Where the undo log lives on the VM: shell lines, run as root, that put
# back what tests changed. It is on the VM, so a run that is killed halfway
# is still undone by the next one.
const UNDO = "/var/tmp/scry-test-undo"

# Records how to undo a change, before making it.
export def will-undo [vm: record, code: string] {
    out $vm $"echo (quote $code) | sudo tee -a ($UNDO) > /dev/null" | ignore
}

# Undoes every recorded change, newest first.
export def undo [vm: record] {
    out $vm $"if [ -e ($UNDO) ]; then tac ($UNDO) | sudo sh -x; sudo rm -f ($UNDO); fi 2>&1" | ignore
}

# What scry has left on the VM, one line each: a process, a temp copy, a
# loaded program of ours, or anything pinned.
export def leftovers [vm: record]: nothing -> list<string> {
    let code = '
        pgrep -a -x scry
        ls -d /tmp/scry.* /var/tmp/scry.* /dev/shm/scry.* 2>/dev/null
        if [ -x /usr/sbin/bpftool ]; then sudo /usr/sbin/bpftool prog show | grep -E "name p[0-9]+ "; else echo "(no bpftool, so programs are not checked)" >&2; fi
        sudo find /sys/fs/bpf -mindepth 1'
    sh $vm $code | get stdout | lines | where { |line| $line != "" }
}
