"""
Approvals: a second person must approve high and critical commands.

Rules enforced here, on the server:
  1. Only senior_operator and admin can open this page.
  2. You can never approve your own request.
  3. The approver must also be allowed to send that command.
  4. Critical commands also need the satellite name typed in.
  5. Every decision and every refused attempt is logged.
"""

from flask import Blueprint, render_template, request, flash, redirect, url_for, abort
from flask_login import login_required, current_user
from app.models import db, User, Satellite, CommandLog
from app.simulator import COMMANDS, execute_command
from app.permissions import can_send, role_required
from app.commands import log_command, check_parameter

approvals_bp = Blueprint("approvals", __name__)


@approvals_bp.route("/approvals")
@login_required
@role_required("senior_operator")
def approvals():
    pending = (CommandLog.query.filter_by(status="pending_approval")
               .order_by(CommandLog.timestamp).all())
    rows = []
    for log in pending:
        command = COMMANDS.get(log.command_type)
        if command is None:
            continue
        own_request = (log.user_id == current_user.id)
        rows.append({
            "log": log,
            "satellite": db.session.get(Satellite, log.satellite_id),
            "requester": db.session.get(User, log.user_id),
            "command": command,
            "own_request": own_request,
            "can_decide": (not own_request) and can_send(current_user, log.command_type),
        })
    return render_template("approvals.html", rows=rows)


@approvals_bp.route("/approvals/<int:log_id>/decide", methods=["POST"])
@login_required
@role_required("senior_operator")
def decide(log_id):
    log = db.session.get(CommandLog, log_id)
    if log is None:
        abort(404)

    # Someone else may have decided it already.
    if log.status != "pending_approval":
        flash("That request has already been decided.", "danger")
        return redirect(url_for("approvals.approvals"))

    decision = request.form.get("decision")
    if decision not in ("approve", "reject"):
        abort(400)

    satellite = db.session.get(Satellite, log.satellite_id)
    command = COMMANDS.get(log.command_type)
    if satellite is None or command is None:
        abort(400)

    # Rule 2: never approve your own request.
    if log.user_id == current_user.id:
        log_command(satellite, log.command_type, log.parameter, "denied",
                    f"{current_user.username} tried to decide their own request #{log.id}")
        abort(403)

    # Rule 3: the approver must be allowed to send this command too.
    if not can_send(current_user, log.command_type):
        log_command(satellite, log.command_type, log.parameter, "denied",
                    f"{current_user.username} ({current_user.role}) is not allowed to "
                    f"decide {log.command_type} request #{log.id}")
        abort(403)

    # Reject: no command runs.
    if decision == "reject":
        log.status = "rejected"
        log.approved_by_id = current_user.id
        db.session.commit()
        log_command(satellite, log.command_type, log.parameter, "rejected",
                    f"{current_user.username} rejected request #{log.id}")
        flash("Request rejected. Nothing was sent to the satellite.", "success")
        return redirect(url_for("approvals.approvals"))

    # Rule 4: critical commands need the satellite name typed in.
    if command["risk"] == "critical":
        typed = request.form.get("typed_name", "").strip()
        if typed != satellite.name:
            flash(f"Type the satellite name exactly ({satellite.name}) to approve.", "danger")
            return redirect(url_for("approvals.approvals"))

    # Check the value again (defense in depth), then run it.
    problem = check_parameter(log.command_type, log.parameter or "")
    if problem:
        flash(problem, "danger")
        return redirect(url_for("approvals.approvals"))

    try:
        result = execute_command(satellite, log.command_type, log.parameter or "")
        outcome, message = "executed", result
    except ValueError as error:
        db.session.rollback()
        outcome, message = "failed", str(error)

    log = db.session.get(CommandLog, log_id)  # reload after commit or rollback
    log.status = "approved"
    log.approved_by_id = current_user.id
    db.session.commit()
    log_command(satellite, log.command_type, log.parameter, outcome,
                f"Approved by {current_user.username} (requested by user #{log.user_id}): {message}")
    flash(message, "success" if outcome == "executed" else "danger")
    return redirect(url_for("approvals.approvals"))