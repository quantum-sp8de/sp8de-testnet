# SPDX-License-Identifier: Apache-2.0
"""Shell Tab-Completion Generators (`sp8de_cli/completions.py`).

Generates deterministic `bash`, `zsh`, and `powershell` completion scripts
covering every `sp8de` command group, subcommand, and option flag.
"""

from __future__ import annotations

from typing import Dict, Tuple

from sp8de_cli import __version__

SUBCOMMANDS_BY_GROUP: Dict[str, Tuple[str, ...]] = {
    "version": (),
    "doctor": (),
    "hw": ("status", "test", "bridge", "fleet-audit"),
    "onboard": ("status", "ask", "faucet-check", "esr"),
    "game": ("templates", "scaffold", "audit", "launch-esr", "chess"),
    "contracts": ("list", "build", "audit", "fuzz"),
    "studio": ("serve", "paths"),
    "verify": (),
    "completion": ("bash", "zsh", "powershell"),
    "pqc": ("selftest", "ring-init", "ring-rotate", "ring-verify", "bench"),
    "cert": ("ca-esr", "batch-root", "notarize-esr", "quarantine-esr", "inspect"),
    "claim": ("check", "merkle-proof", "eip191-msg"),
    "chain": ("status", "qrn-pool", "bls-qc", "account"),
    "proof": ("verify",),
    "agent": ("status", "regagent-esr", "pause-drill"),
    "gov": ("proposals", "validators", "vote-esr"),
    "vault": ("init", "seal", "verify", "restore", "freeze-esr"),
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
    return f"""# bash completion for sp8de CLI v{__version__}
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
                COMPREPLY=( $(compgen -W "templates scaffold audit launch-esr chess --json --help" -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "--template --archetype --out --spec --project-dir --rounds --self-test --owner --contract --pool-mode --mode --bet --stake --depth --match-id --max-plies --moves --spin-only --resign --interactive --json --help" -- "$cur") )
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
        pqc)
            if [[ -z "$sub" ]]; then
                COMPREPLY=( $(compgen -W "selftest ring-init ring-rotate ring-verify bench --json --help" -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "--account --slots --threshold --tier --max-age-sec --max-uses --digest --iterations --chain-id --json --help" -- "$cur") )
            fi
            ;;
        cert)
            if [[ -z "$sub" ]]; then
                COMPREPLY=( $(compgen -W "ca-esr batch-root notarize-esr quarantine-esr inspect --json --help" -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "--corp --org --root-hash --bond --tier --hashes --batch-id --ttl-sec --signer --artifact-hash --beacon-q --block-num --actor --target --freeze --account --rpc-url --offline --chain-id --json --help" -- "$cur") )
            fi
            ;;
        claim)
            if [[ -z "$sub" ]]; then
                COMPREPLY=( $(compgen -W "check merkle-proof eip191-msg --json --help" -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "--eth-addr --sp8de-account --amount --symbol --rpc-url --offline --chain-id --json --help" -- "$cur") )
            fi
            ;;
        chain)
            if [[ -z "$sub" ]]; then
                COMPREPLY=( $(compgen -W "status qrn-pool bls-qc account --json --help" -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "--account --rpc-url --offline --json --help" -- "$cur") )
            fi
            ;;
        proof)
            if [[ -z "$sub" ]]; then
                COMPREPLY=( $(compgen -W "verify --json --help" -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "--type --json --help" -- "$cur") )
            fi
            ;;
        agent)
            if [[ -z "$sub" ]]; then
                COMPREPLY=( $(compgen -W "status regagent-esr pause-drill --json --help" -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "--account --owner --agent --actor --policy-hash --daily-cap --symbol --rpc-url --offline --chain-id --json --help" -- "$cur") )
            fi
            ;;
        gov)
            if [[ -z "$sub" ]]; then
                COMPREPLY=( $(compgen -W "proposals validators vote-esr --json --help" -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "--voter --proposal-id --choice --rpc-url --offline --chain-id --json --help" -- "$cur") )
            fi
            ;;
        vault)
            if [[ -z "$sub" ]]; then
                COMPREPLY=( $(compgen -W "init seal verify restore freeze-esr --json --help" -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "--out-dir --threshold --shares --kem --account --input --pub --chunk-size --signer --beacon-q --block-num --manifest --payload --simulate-tamper --sealed-dk --out --actor --target --reason-hash --chain-id --json --help" -- "$cur") )
            fi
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
    return f"""#compdef sp8de
# zsh completion for sp8de CLI v{__version__}

_sp8de() {{
    local -a commands
    commands=(
        'version:Show SP8DE CLI v{__version__} version, chain_id, M8 freeze, and artifact digests'
        'doctor:Run read-only host, observer, :7852 bridge, and COM6/USB readiness audit'
        'hw:Inspect and verify physical QCicada USB sticks and :7852 hardware bridge'
        'onboard:Onboarding status, Copilot Q&A, faucet check, and unsigned esr:// builder'
        'game:List templates, scaffold C++17/Compose/React games, audit 100k rounds, and launch tables'
        'contracts:List, build (Zig WASM32), static-audit, and property-fuzz all 13 WASM32 + 5 EVM contracts'
        'studio:Serve UnifiedSiteGateway (/studio/, /arcade/, /colosseum/, /explorer/, /whitepaper/)'
        'pqc:Spin #4 Post-Quantum Cryptography (ML-KEM-1024, X-Wing, ML-DSA-65/87, WOTS+, QRATCHET)'
        'cert:Enterprise PKI, Certificate Transparency & QRNG Notarization via spade.cert'
        'claim:1:1 ERC-20 SPX -> Native SPAX/SPX Merkle claim tools'
        'chain:Read-only Savanna 1.0s observer RPC & QRNG pool inspector'
        'proof:Standalone cryptographic proof verification (WOTS+, ML-DSA, X-Wing, DLEQ)'
        'agent:AI Agent PolicyProxy (spade.guard) status, registration & 1.0s pauseagent drill'
        'gov:spade.gov governance proposals, validators & unsigned castvote esr://'
        'vault:Self-securing post-quantum backups (ML-KEM / X-Wing + Feldman VSS + spade.cert)'
        'verify:Run SP8DE Spin verification gates, paper constants check, and gate_scanner'
        'completion:Emit shell tab-completion script (bash, zsh, powershell)'
    )

    if (( CURRENT == 2 )); then
        _describe -t commands 'sp8de command' commands
        return
    fi

    case "${{words[2]}}" in
        hw)
            local -a sub=('status' 'test' 'bridge' 'fleet-audit')
            _describe -t sub 'hw subcommand' sub
            ;;
        onboard)
            local -a sub=('status' 'ask' 'faucet-check' 'esr')
            _describe -t sub 'onboard subcommand' sub
            ;;
        game)
            local -a sub=('templates' 'scaffold' 'audit' 'launch-esr' 'chess')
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
        pqc)
            local -a sub=('selftest' 'ring-init' 'ring-rotate' 'ring-verify' 'bench')
            _describe -t sub 'pqc subcommand' sub
            ;;
        cert)
            local -a sub=('ca-esr' 'batch-root' 'notarize-esr' 'quarantine-esr' 'inspect')
            _describe -t sub 'cert subcommand' sub
            ;;
        claim)
            local -a sub=('check' 'merkle-proof' 'eip191-msg')
            _describe -t sub 'claim subcommand' sub
            ;;
        chain)
            local -a sub=('status' 'qrn-pool' 'bls-qc' 'account')
            _describe -t sub 'chain subcommand' sub
            ;;
        proof)
            local -a sub=('verify')
            _describe -t sub 'proof subcommand' sub
            ;;
        agent)
            local -a sub=('status' 'regagent-esr' 'pause-drill')
            _describe -t sub 'agent subcommand' sub
            ;;
        gov)
            local -a sub=('proposals' 'validators' 'vote-esr')
            _describe -t sub 'gov subcommand' sub
            ;;
        vault)
            local -a sub=('init' 'seal' 'verify' 'restore' 'freeze-esr')
            _describe -t sub 'vault subcommand' sub
            ;;
        completion)
            local -a sub=('bash' 'zsh' 'powershell')
            _describe -t sub 'shell' sub
            ;;
        verify)
            _values 'flags' '--quick' '--full' '--json' '--help'
            ;;
    esac
}}

compdef _sp8de sp8de
"""


def render_powershell_completion() -> str:
    return f"""# PowerShell completion for sp8de CLI v{__version__}
Register-ArgumentCompleter -Native -CommandName sp8de -ScriptBlock {{
    param($wordToComplete, $commandAst, $cursorPosition)
    $tokens = $commandAst.CommandElements | ForEach-Object {{ $_.Extent.Text }}
    $subMap = @{{
        'hw'         = @('status', 'test', 'bridge', 'fleet-audit', '--json')
        'onboard'    = @('status', 'ask', 'faucet-check', 'esr', '--json')
        'game'       = @('templates', 'scaffold', 'audit', 'launch-esr', 'chess', '--json')
        'contracts'  = @('list', 'build', 'audit', 'fuzz', '--json')
        'studio'     = @('serve', 'paths', '--host', '--port', '--json')
        'pqc'        = @('selftest', 'ring-init', 'ring-rotate', 'ring-verify', 'bench', '--json')
        'cert'       = @('ca-esr', 'batch-root', 'notarize-esr', 'quarantine-esr', 'inspect', '--json')
        'claim'      = @('check', 'merkle-proof', 'eip191-msg', '--json')
        'chain'      = @('status', 'qrn-pool', 'bls-qc', 'account', '--json')
        'proof'      = @('verify', '--type', '--json')
        'agent'      = @('status', 'regagent-esr', 'pause-drill', '--json')
        'gov'        = @('proposals', 'validators', 'vote-esr', '--json')
        'vault'      = @('init', 'seal', 'verify', 'restore', 'freeze-esr', '--json')
        'verify'     = @('--quick', '--full', '--json')
        'doctor'     = @('--json', '--rpc-url', '--bridge-url', '--account', '--skip-network')
        'version'    = @('--json')
        'completion' = @('bash', 'zsh', 'powershell')
    }}
    $nonFlag = @($tokens | Select-Object -Skip 1 | Where-Object {{ $_ -notlike '-*' }})
    if ($nonFlag.Count -eq 0) {{
        $candidates = @('version', 'doctor', 'hw', 'onboard', 'game', 'contracts', 'studio', 'pqc', 'cert', 'claim', 'chain', 'proof', 'agent', 'gov', 'vault', 'verify', 'completion', '--json', '--help')
    }} else {{
        $grp = $nonFlag[0]
        $candidates = if ($subMap.ContainsKey($grp)) {{ $subMap[$grp] }} else {{ @('--json', '--help') }}
    }}
    $candidates | Where-Object {{ $_ -like "$wordToComplete*" }} | ForEach-Object {{
        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
    }}
}}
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
