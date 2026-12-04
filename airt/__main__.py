import sys

if __name__ == "__main__":
    if sys.argv[1:2] == ["hook-guard"]:        # runs before every tool call of the client: skip the heavy imports
        from .guard import hook_main
        raise SystemExit(hook_main(sys.argv[2:]))
    from .cli import main
    raise SystemExit(main())
