"""Active/saved mode separation; use one registered command and reject mixed inputs."""

from __future__ import annotations

import json

import typer

from pkcs11_check.active.schema import Profile

MODULE_OPTIONS = frozenset(
    {
        "module",
        "active",
        "seconds",
        "slot",
        "case_limit",
        "info_limit",
        "info_mechanisms",
        "order",
        "fixture_store",
        "fixture",
        "module_digest",
        "resume_journal",
        "accept_uncertain",
        "journal",
    }
)


def route(ctx: typer.Context) -> bool:
    supplied = {
        k
        for k in ctx.params
        if getattr(ctx.get_parameter_source(k), "name", None)
        not in (None, "DEFAULT", "DEFAULT_MAP")
    }
    params = ctx.params
    module = params.get("module")
    recover = params.get("recover_journal")
    output = params["output"]

    plan_info = params.get("plan_info", False)
    if plan_info and (module is not None or recover is None or not params.get("mechanisms")):
        raise typer.BadParameter(
            "--plan-info needs --recover-journal and one or more --mechanism IDs; no live module."
        )
    display_options = {"inventory_view", "mechanisms", "plan_info"}
    if module is None and recover is None:
        if supplied & (MODULE_OPTIONS | display_options):
            raise typer.BadParameter("Use module-mode options with --module.")
        return False
    filters = params.get("mechanisms") or []
    inventory = params.get("inventory_view")
    if filters and inventory:
        raise typer.BadParameter("Choose all inventory or particular mechanism filters.")
    from pkcs11_check.active.views import describe, format_view, mechanism_ids

    try:
        selected = mechanism_ids(filters)
        named = tuple(mechanism_ids(params.get("info_mechanisms") or [])) or None
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from None

    if named and (module is None or params["active"] or "info_limit" in supplied or recover):
        raise typer.BadParameter(
            "--read-info requires a passive --module without --mechanism-info-limit or recovery."
        )

    def show(d: Profile) -> None:
        from pkcs11_check.active.run import summary

        view = describe(d, selected if filters else None) if inventory or filters else None
        if output == "json":
            # Default output stays precisely the original active receipt, including replay.
            body = (
                d
                if view is None
                else {"schema": "pkcs11-check/active-display/1", "receipt": d, "view": view}
            )
            typer.echo(json.dumps(body, sort_keys=True, indent=2))
        else:
            typer.echo(
                "\n".join(
                    summary(d, examples=view is None) + ([] if view is None else format_view(view))
                )
            )
        if d["status"] != "finished":
            raise typer.Exit(1)

    if recover is not None:
        if supplied - ({"recover_journal", "output"} | display_options):
            raise typer.BadParameter("Read a journal on its own with --recover-journal.")
        from pkcs11_check.active.metadata_schedule import UnsupportedJournalVersionError
        from pkcs11_check.active.recovery import recover as read

        try:
            d = read(recover)
        except UnsupportedJournalVersionError as exc:
            raise typer.BadParameter(str(exc)) from None
        except (ValueError, OSError, TypeError, KeyError, IndexError):
            raise typer.BadParameter("Not a readable bounded active journal.") from None
        if plan_info:
            from pkcs11_check.active.metadata_plan import plan
            from pkcs11_check.active.metadata_plan import summary as plan_summary

            projection = plan(d, selected)
            typer.echo(
                json.dumps(projection, sort_keys=True, indent=2)
                if output == "json"
                else "\n".join(plan_summary(projection))
            )
            if d["status"] != "finished":
                raise typer.Exit(1)
        else:
            show(d)
        return True
    if module is None:
        raise typer.BadParameter("A module path is required for a live fixture.")
    if supplied - MODULE_OPTIONS - {"output"} - display_options:
        raise typer.BadParameter("Choose module mode or saved-evidence inputs, not both.")
    from pkcs11_check.active.continuation import ResumePolicyError
    from pkcs11_check.active.run import run

    def progress(d: Profile) -> None:
        if output != "summary":
            return
        if d["attempts"]:
            a = d["attempts"][-1]
            typer.echo(f"Observed {a['case_id']}: {a['status']}", err=True)
        elif d["advertised"] is not None:
            typer.echo(f"Inventory: {len(d['advertised'])} advertised mechanisms.", err=True)

    try:
        d = run(
            module,
            active=params["active"],
            seconds=params["seconds"],
            slot=params["slot"],
            ceiling=params["case_limit"],
            info_limit=params["info_limit"],
            info_targets=named,
            strategy=params["order"],
            expected=params["module_digest"],
            fixture=params["fixture"],
            fixture_store=params["fixture_store"],
            resume_journal=params["resume_journal"],
            accept_uncertain=params["accept_uncertain"],
            journal=params["journal"],
            on_progress=progress,
        )
    except ResumePolicyError as exc:
        raise typer.BadParameter(str(exc)) from None
    except (ValueError, OSError):
        raise typer.BadParameter(
            "Cannot start or save this run: check the fixture, prior journal and new journal path."
        ) from None
    show(d)
    return True
