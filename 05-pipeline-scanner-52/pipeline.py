"""CLI del pipeline integrado de admisión y evaluación experimental."""

import argparse

from scanner_wrapper import validate_timeout


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--admit", action="store_true", help="Evalúa y publica la admisión local para MCP.")
    modes.add_argument("--full-evaluation", action="store_true", help="Ejecuta admisión y ambos benchmarks.")
    modes.add_argument("--visualize", metavar="RUN_ID", help="Genera gráficos de una admisión ya registrada.")
    modes.add_argument("--review", metavar="RUN_ID", help="Registra una decisión administrativa interactiva.")
    modes.add_argument("--visualize-session", metavar="SESSION_ID", help="Regenera ambos gráficos sin ejecutar evaluadores.")
    modes.add_argument("--status", action="store_true", help="Consulta la autorización MCP efectiva.")
    parser.add_argument("--scanner-timeout", type=float, default=30, metavar="SEGUNDOS")
    args = parser.parse_args()
    if args.review is not None or args.status:
        from admission_review import review_cli, status_cli

        return status_cli() if args.status else review_cli(args.review)
    if args.visualize is not None:
        from admission_visuals import visualize_existing

        return visualize_existing(args.visualize)
    if args.visualize_session is not None:
        from experimental_session import visualize_session

        return visualize_session(args.visualize_session)
    try:
        timeout = validate_timeout(args.scanner_timeout)
    except ValueError as error:
        parser.error(str(error))
    if args.full_evaluation:
        from experimental_session import run_full

        return run_full(timeout)

    from admission_store import run_cli

    return run_cli(timeout)


if __name__ == "__main__":
    raise SystemExit(main())
