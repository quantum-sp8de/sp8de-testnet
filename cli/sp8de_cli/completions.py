# SPDX-License-Identifier: Apache-2.0
"""Shell Tab-Completion Generators (`sp8de_cli/completions.py`).

Generates deterministic `bash`, `zsh`, and `powershell` completion scripts
covering every `sp8de` command group, subcommand, and option flag.
"""

from __future__ import annotations

from typing import Dict, Tuple

SUBCOMMANDS_BY_GROUP: Dict[str, Tuple[str, ...]] = {
    "version": (),
    "doctor": (),
    "hw": ("status", "test", "bridge", "fleet-audit"),
    "onboard": ("status", "ask", "faucet-check", "esr"),
    "game": ("templates", "scaffold", "audit", "launch-esr"),
    "contracts": ("list", "build", "audit", "fuzz"),
    "studio": ("serve", "paths"),
    "verify": (),
    "completion": ("bash", "zsh", "powershell"),
}

ESR_SUBINTENTS: Tuple[str, ...] = (
    "transfer",
    "stake",
    "buy-credits",
    "authsession",
    "launch-table",
    "approve-dev",
)


def render_bash_completion() -> str:
    top_words = " ".join(list(SUBCOMMANDS_BY_GROUP.keys()) + ["--json", "--version", "--help"])
    return f"""# bash completion for sp8de CLI v2.2.0
_sp8de_completions() {{
    local cur prev words cword
    COMPREPLY=()
    cur="${{COMP_WORDS[COMP_CWORD]}}"
    prev="${{COMP_WORDS[COMP_CWORD-1]}}"

    local cmd=""
    local sub=""
    local i=1
    while [[ $i -lt $COMP_CWORD ]]; do
        local w="${{COMP_WORDS[$i]}}"
        if [[ "$w" != -* ]]; then
            if [[ -z "$cmd" ]]; then
                cmd="$w"
            elif [[ -z "$sub" ]]; then
                sub="$w"
            fi
        fi
        ((i++))
    done

    if [[ -z "$cmd" ]]; then
        COMPREPLY=( $(compgen -W "{top_words}" -- "$cur") )
        return 0
    fi

    case "$cmd" in
        version)
            COMPREPLY=( $(compgen -W "--json --help" -- "$cur") )
            ;;
        doctor)
            COMPREPLY=( $(compgen -W "--json --rpc-url --bridge-url --account --role --skip-network --help" -- "$cur") )
            ;;
        hw)
            if [[ -z "$sub" ]]; then
                COMPREPLY=( $(compgen -W "status test bridge fleet-audit --json --help" -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "--device --self-test --sample-bytes --batch-id --host --port --json --help" -- "$cur") )
            fi
            ;;
        onboard)
            if [[ -z "$sub" ]]; then
                COMPREPLY=( $(compgen -W "status ask faucet-check esr --json --help" -- "$cur") )
            elif [[ "$sub" == "esr" ]]; then
                COMPREPLY=( $(compgen -W "{' '.join(ESR_SUBINTENTS)} --from --to --amount --memo --player --owner --table-id --pubkey --session-pubkey --pool-mode --table-salt --commitment --ttl-sec --json --help" -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "--account --owner-pubkey --active-pubkey --faucet-url --rpc-url --role-card --topic --list-topics --offline --json --help" -- "$cur") )
            fi
            ;;
        game)
            if [[ -z "$sub" ]]; then
                COMPREPLY=( $(compgen -W "templates scaffold audit launch-esr --json --help" -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "--template --archetype --out --spec --project-dir --rounds --self-test --owner --contract --pool-mode --json --help" -- "$cur") )
            fi
            ;;
        contracts)
            if [[ -z "$sub" ]]; then
                COMPREPLY=( $(compgen -W "list build audit fuzz --json --help" -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "--target --iterations --seed --out-dir --check --json --help" -- "$cur") )
            fi
            ;;
        studio)
            if [[ -z "$sub" ]]; then
                COMPREPLY=( $(compgen -W "serve paths --json --help" -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "--host --port --rpc-url --self-test --json --help" -- "$cur") )
            fi
            ;;
        verify)
            COMPREPLY=( $(compgen -W "--quick --full --json --help" -- "$cur") )
            ;;
        completion)
            COMPREPLY=( $(compgen -W "bash zsh powershell --help" -- "$cur") )
            ;;
    esac
    return 0
}}
complete -F _sp8de_completions sp8de
"""


def render_zsh_completion() -> str:
    return """#compdef sp8de
# zsh completion for sp8de CLI v2.2.0

_sp8de() {
    local -a commands
    commands=(
        'version:Show SP8DE CLI v2.2.0 version, chain_id, M8 freeze, and artifact digests'
        'doctor:Run read-only host, observer, :7852 bridge, and COM6/USB readiness audit'
        'hw:Inspect and verify physical QCicada USB sticks and :7852 hardware bridge'
        'onboard:Onboarding status, Copilot Q&A, faucet check, and unsigned esr:// builder'
        'game:List templates, scaffold C++17/Compose/React games, audit 100k rounds, and launch tables'
        'contracts:List, build (Zig WASM32), static-audit, and property-fuzz all 12 SP8DE contracts'
        'studio:Serve UnifiedSiteGateway (/studio/, /arcade/, /colosseum/, /explorer/, /whitepaper/)'
        'verify:Run SP8DE Spin verification gates, paper constants check, and gate_scanner'
        'completion:Emit shell tab-completion script (bash, zsh, powershell)'
    )

    if (( CURRENT == 2 )); then
        _describe -t commands 'sp8de command' commands
        return
    fi

    case "${words[2]}" in
        hw)
            local -a sub=('status' 'test' 'bridge' 'fleet-audit')
            _describe -t sub 'hw subcommand' sub
            ;;
        onboard)
            local -a sub=('status' 'ask' 'faucet-check' 'esr')
            _describe -t sub 'onboard subcommand' sub
            ;;
        game)
            local -a sub=('templates' 'scaffold' 'audit' 'launch-esr')
            _describe -t sub 'game subcommand' sub
            ;;
        contracts)
            local -a sub=('list' 'build' 'audit' 'fuzz')
            _describe -t sub 'contracts subcommand' sub
            ;;
        studio)
            local -a sub=('serve' 'paths')
            _describe -t sub 'studio subcommand' sub
            ;;
        completion)
            local -a sub=('bash' 'zsh' 'powershell')
            _describe -t sub 'shell' sub
            ;;
        verify)
            _values 'flags' '--quick' '--full' '--json' '--help'
            ;;
    esac
}

compdef _sp8de sp8de
"""


def render_powershell_completion() -> str:
    return """# PowerShell completion for sp8de CLI v2.2.0
Register-ArgumentCompleter -Native -CommandName sp8de -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)
    $tokens = $commandAst.CommandElements | ForEach-Object { $_.Extent.Text }
    $subMap = @{
        'hw'         = @('status', 'test', 'bridge', 'fleet-audit', '--json')
        'onboard'    = @('status', 'ask', 'faucet-check', 'esr', '--json')
        'game'       = @('templates', 'scaffold', 'audit', 'launch-esr', '--json')
        'contracts'  = @('list', 'build', 'audit', 'fuzz', '--json')
        'studio'     = @('serve', 'paths', '--host', '--port', '--json')
        'verify'     = @('--quick', '--full', '--json')
        'doctor'     = @('--json', '--rpc-url', '--bridge-url', '--account', '--skip-network')
        'version'    = @('--json')
        'completion' = @('bash', 'zsh', 'powershell')
    }
    $nonFlag = @($tokens | Select-Object -Skip 1 | Where-Object { $_ -notlike '-*' })
    if ($nonFlag.Count -eq 0) {
        $candidates = @('version', 'doctor', 'hw', 'onboard', 'game', 'contracts', 'studio', 'verify', 'completion', '--json', '--help')
    } else {
        $grp = $nonFlag[0]
        $candidates = if ($subMap.ContainsKey($grp)) { $subMap[$grp] } else { @('--json', '--help') }
    }
    $candidates | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
    }
}
"""


def render_completion(shell: str) -> str:
    key = shell.strip().lower()
    if key == "bash":
        return render_bash_completion()
    if key == "zsh":
        return render_zsh_completion()
    if key in ("powershell", "pwsh"):
        return render_powershell_completion()
    raise ValueError(f"Unsupported shell {shell!r}; expected bash, zsh, or powershell")
