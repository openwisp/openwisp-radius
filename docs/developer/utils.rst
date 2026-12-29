Code Utilities
==============

.. include:: ../partials/developer-docs.rst

.. contents:: **Table of Contents**:
    :depth: 2
    :local:

Signals
-------

``radius_accounting_success``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

**Path**: ``openwisp_radius.signals.radius_accounting_success``

**Arguments**:

- ``sender`` : ``AccountingView``
- ``accounting_data`` (``dict``): accounting information
- ``view``: instance of ``AccountingView``

This signal is emitted every time the accounting REST API endpoint
completes successfully, just before the response is returned.

The ``view`` argument can also be used to access the ``request`` object
i.e. ``view.request``.

``radius_accounting_closed``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

**Path**: ``openwisp_radius.signals.radius_accounting_closed``

**Arguments**:

- ``sender``: ``RadiusAccounting`` model class
- ``instance``: closed ``RadiusAccounting`` instance

This signal is emitted when a ``RadiusAccounting`` session is closed. For
regular ``save()`` paths, it is emitted only when ``stop_time`` changes
from ``None`` to any value, or when a closed session is created directly.
Editing an already closed session does not emit this signal again.

The signal is emitted after the database transaction is committed.

Integrations which need to react to closed accounting sessions should
listen to this signal. For example, the monitoring integration uses this
signal to write RADIUS traffic snapshots for sessions closed by regular
``post_save`` paths, ``Accounting-On`` packets and automatic stale-session
cleanup.

When closing multiple sessions with ``bulk_update()``, use
``RadiusAccounting.emit_radius_accounting_closed()`` after the database
update to emit this signal once for each closed session.

``radius_accounting_cleanup``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

**Path**: ``openwisp_radius.signals.radius_accounting_cleanup``

The ``delete_old_radacct`` command sends this signal before deleting
closed sessions. The sender is the ``RadiusAccounting`` model and
``queryset`` contains the sessions selected for deletion. Receivers return
a context manager which yields a preparation callable. The command calls
it with the queryset inside the deletion transaction, then registers its
returned callable to run after commit. The context remains open through
the commit.
Session-targeted CoA operations
-------------------------------

Integrations can change a user's RADIUS group membership without
triggering the automatic CoA signal by calling ``change_group`` on a
``RadiusUserGroup`` instance:

.. code-block:: python

    radius_user_group.change_group(new_group, send_coa=False)

``change_group`` validates that the new group belongs to the same
organization. The default ``send_coa=True`` preserves automatic CoA
behavior. Setting ``send_coa=False`` skips the automatic operation for
that change.

To disconnect sessions that were open before a policy change, integrations
can capture and queue those sessions explicitly:

.. code-block:: python

    from django.db import transaction
    from openwisp_radius.coa import coa_manager

    with transaction.atomic():
        targets = coa_manager.capture_sessions(user, organization)
        radius_user_group.change_group(new_group, send_coa=False)
        coa_manager.queue_disconnects(user, organization, targets)

``capture_sessions`` returns identifiable open accounting sessions for the
user and organization. ``queue_disconnects`` registers one disconnect task
per captured session with ``transaction.on_commit``. The task revalidates
the user, organization, NAS, session ID, start time, open state and reuse
condition before sending a disconnect. It retries failed disconnect
requests up to three times.

Disconnect task publication is attempted for every captured target. A
broker failure is logged and does not prevent later targets or independent
commit callbacks from being attempted. The membership change is already
committed when a publication failure occurs, so callers may need to retry
or otherwise recover the missed task. Each target publication is
independent; other targets may still be queued successfully after one
target fails.

.. _radius_captive_portal_mock_views:

Captive portal mock views
-------------------------

The development environment of openwisp-radius provides two URLs that mock
the behavior of a captive portal, these URLs can be used when testing
frontend applications like :doc:`OpenWISP WiFi Login Pages
</wifi-login-pages/index>` during development.

.. note::

    These views are meant to be used just for development and testing.

Captive Portal Login Mock View
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

- **URL**: ``http://localhost:8000/captive-portal-mock/login/``.
- **POST fields**: ``auth_pass`` or ``password``.

This view handles the captive portal login process by first checking for
either an ``auth_pass`` or ``password`` in the POST request data. It then
attempts to find a corresponding ``RadiusToken`` instance where the key
matches the provided value. If a matching token is found and there are no
active sessions (i.e., no open ``RadiusAccounting`` records), then it
creates a new radius session for the user. If successful, the user is
considered logged in.

Captive Portal Logout Mock View
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

- **URL**: ``http://localhost:8000/captive-portal-mock/logout/``.
- **POST fields**: ``logout_id``.

This view looks for an entry in the ``radacct`` table where ``session_id``
matches the value passed in the ``logout_id`` POST field. If such an entry
is found, the view makes a ``POST`` request to the accounting view to mark
the session as terminated, using ``User-Request`` as the termination
cause.
