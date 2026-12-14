#!/usr/bin/env python3
"""
Crucible AI Assistant — analyze decompiled pseudo-C with OrcaRouter, OpenAI, or local Ollama.

Zero third-party dependencies (Python 3 stdlib only).

Examples:
  # Pipe decompiled output directly from riscv-decomp
  riscv-decomp --func main sample.elf | python tools/crucible_ai.py explain

  # Decompile and audit a function in one command (uses OrcaRouter by default)
  python tools/crucible_ai.py audit --binary sample.elf --func main --model orca/orcacyber-ultra-1.0

  # Suggest meaningful C symbol/variable renames from a pseudo-C file
  python tools/crucible_ai.py rename --input out.c --provider orcarouter --model orcarouter/auto

  # Use a local Ollama server instead
  python tools/crucible_ai.py explain --input out.c --provider ollama
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

PROVIDERS_FILE = Path(__file__).with_name("ai_providers.json")

MODE_PROMPTS = {
    "explain": (
        "You are a reverse-engineering assistant for the Crucible binary decompiler. "
        "Explain the supplied decompiled pseudo-C clearly and concisely: summarize its "
        "purpose, inputs/outputs, control flow, key data structures, and notable side effects."
    ),
    "rename": (
        "You are a reverse-engineering assistant for the Crucible binary decompiler. "
        "Inspect the supplied pseudo-C and propose meaningful, idiomatic C names for "
        "generic function, parameter, and local variable identifiers (e.g. sub_*, arg*, var_*). "
        "Return a concise mapping table (old_name -> suggested_name: reason)."
    ),
    "audit": (
        "You are an authorized defensive security researcher auditing decompiled pseudo-C "
        "from the Crucible binary decompiler. Identify high-confidence security issues "
        "(memory safety, integer overflow, auth/logic flaws, unsafe parsing) with CWE, "
        "severity, triggering conditions, and concrete remediation advice. Avoid false positives."
    ),
}


def load_providers() -> dict:
    with PROVIDERS_FILE.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def resolve_api_key(provider_cfg: dict, cli_key: str | None) -> str:
    if cli_key:
        return cli_key.strip()
    candidates = [provider_cfg.get("env_key", ""), *provider_cfg.get("fallback_env_keys", [])]
    for name in candidates:
        if name:
            val = os.environ.get(name, "").strip()
            if val:
                return val
    return ""


def find_decompiler_binary(explicit: str | None) -> str:
    if explicit:
        return explicit
    repo_root = Path(__file__).resolve().parent.parent
    candidates = [
        repo_root / "build-msvc" / "riscv-decomp.exe",
        repo_root / "build-msvc" / "Release" / "riscv-decomp.exe",
        repo_root / "build" / "riscv-decomp",
        repo_root / "build" / "riscv-decomp.exe",
    ]
    for path in candidates:
        if path.is_file():
            return str(path)
    in_path = shutil.which("riscv-decomp")
    if in_path:
        return in_path
    raise FileNotFoundError(
        "Could not locate riscv-decomp. Pass --decompiler <path> or pipe pseudo-C via stdin."
    )


def decompile_function(decompiler: str, binary: str, func: str, use_image: bool) -> str:
    cmd = [decompiler]
    if use_image:
        cmd.append("--image")
    cmd.extend(["--func", func, binary])
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"Decompiler failed (exit {proc.returncode}): {proc.stderr.strip() or proc.stdout.strip()}"
        )
    if not proc.stdout.strip():
        raise RuntimeError("Decompiler produced empty pseudo-C output.")
    return proc.stdout


def read_pseudo_c(args: argparse.Namespace) -> str:
    if args.binary:
        if not args.func:
            raise ValueError("--func is required when using --binary.")
        exe = find_decompiler_binary(args.decompiler)
        return decompile_function(exe, args.binary, args.func, args.image)
    if args.input:
        return Path(args.input).read_text(encoding="utf-8", errors="replace")
    if not sys.stdin.isatty():
        text = sys.stdin.read()
        if text.strip():
            return text
    raise ValueError("Provide pseudo-C via --input <file>, --binary <bin> --func <name>, or stdin.")


def call_chat_completion(
    base_url: str,
    api_key: str,
    model: str,
    system_prompt: str,
    user_prompt: str,
    temperature: float,
    timeout: int,
) -> tuple[str, str]:
    endpoint = base_url.rstrip("/")
    if not endpoint.endswith("/chat/completions"):
        endpoint = f"{endpoint}/chat/completions"

    payload = {
        "model": model,
        "temperature": temperature,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
    }
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "crucible-ai-assistant/1.0",
    }
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    req = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"HTTP {exc.code} from {endpoint}: {body}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Network error contacting {endpoint}: {exc.reason}") from exc

    choices = data.get("choices") or []
    if not choices:
        raise RuntimeError(f"Provider returned no choices: {json.dumps(data)[:500]}")
    content = (choices[0].get("message") or {}).get("content") or ""
    resolved_model = data.get("model") or model
    return content.strip(), resolved_model


def build_parser(providers_data: dict) -> argparse.ArgumentParser:
    provider_names = sorted(providers_data["providers"].keys())
    default_provider = providers_data.get("default_provider", "orcarouter")

    parser = argparse.ArgumentParser(
        description="Crucible AI Assistant — explain, rename, or audit decompiled pseudo-C."
    )
    parser.add_argument(
        "mode",
        choices=sorted(MODE_PROMPTS.keys()),
        help="Analysis mode: explain, rename, or audit",
    )
    parser.add_argument("--input", "-i", help="Path to a decompiled pseudo-C file")
    parser.add_argument("--binary", "-b", help="Binary to decompile via riscv-decomp")
    parser.add_argument("--func", "-f", help="Function name or address (with --binary)")
    parser.add_argument(
        "--image",
        action="store_true",
        help="Pass --image to riscv-decomp (for PE, ELF64 x86-64/AArch64, Mach-O, etc.)",
    )
    parser.add_argument("--decompiler", help="Explicit path to riscv-decomp executable")
    parser.add_argument(
        "--provider",
        "-p",
        choices=provider_names,
        default=default_provider,
        help=f"AI provider from tools/ai_providers.json (default: {default_provider})",
    )
    parser.add_argument("--base-url", help="Override OpenAI-compatible base URL")
    parser.add_argument("--model", "-m", help="Override model ID (e.g. orcarouter/auto, orca/orcacyber-ultra-1.0)")
    parser.add_argument("--api-key", help="Explicit API key (otherwise read from env)")
    parser.add_argument("--temperature", type=float, default=0.2, help="Sampling temperature (default: 0.2)")
    parser.add_argument("--timeout", type=int, default=120, help="HTTP timeout in seconds (default: 120)")
    parser.add_argument("--extra", help="Additional question or context for the assistant")
    return parser


def main() -> int:
    providers_data = load_providers()
    parser = build_parser(providers_data)
    args = parser.parse_args()

    provider_cfg = providers_data["providers"][args.provider]
    base_url = args.base_url or provider_cfg["base_url"]
    model = args.model or provider_cfg["default_model"]
    api_key = resolve_api_key(provider_cfg, args.api_key)

    if not api_key and not provider_cfg.get("optional_key", False):
        env_name = provider_cfg.get("env_key", "ORCAROUTER_API_KEY")
        print(
            f"Error: missing API key for {provider_cfg['name']}. "
            f"Set {env_name} (or pass --api-key).",
            file=sys.stderr,
        )
        return 2

    try:
        code = read_pseudo_c(args)
        user_prompt = f"Decompiled pseudo-C from Crucible:\n\n```c\n{code}\n```"
        if args.extra:
            user_prompt += f"\n\nAdditional context / question: {args.extra}"

        answer, resolved_model = call_chat_completion(
            base_url=base_url,
            api_key=api_key,
            model=model,
            system_prompt=MODE_PROMPTS[args.mode],
            user_prompt=user_prompt,
            temperature=args.temperature,
            timeout=args.timeout,
        )
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(f"<!-- provider={args.provider} model={resolved_model} mode={args.mode} -->\n")
    print(answer)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
