.. _integration_with_openwisp_monitoring:

Integration with OpenWISP Monitoring
====================================

OpenWISP RADIUS includes an optional Django sub-app that adds integration
with :doc:`OpenWISP Monitoring </monitoring/index>` to provide RADIUS
metrics.

.. image:: ../images/radius-dashboard-charts.png
    :alt: RADIUS session dashboard charts

RADIUS metrics
--------------

1. User registrations
~~~~~~~~~~~~~~~~~~~~~

.. image:: ../images/user-registration-chart.png
    :alt: User registration chart

This chart shows number of users signed up using different registration
methods.

2. Total user registrations
~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. image:: ../images/total-user-registration-chart.png
    :alt: Total user registration chart

This chart shows total users registered using different registration
methods in the system on a given date.

3. Unique RADIUS Users
~~~~~~~~~~~~~~~~~~~~~~

.. image:: ../images/unique-radius-session-chart.png
    :alt: Unique RADIUS session chart

This chart shows the unique RADIUS users collected in each period, grouped
by registration method. The total adds these groups, so a user recorded
under more than one method is counted more than once.

If the cache is lost, sessions that ended more than one hour before the
next collection may be omitted. Users can also be missed if the cache is
lost after a collection only partially writes its results.

4. RADIUS traffic
~~~~~~~~~~~~~~~~~

.. image:: ../images/radius-traffic-chart.png
    :alt: RADIUS traffic chart

This chart shows traffic from active and closed sessions. If a collection
is missed, the next successful collection shows the accumulated traffic at
that time, rather than in the periods when it occurred.

Enabling RADIUS metrics in Django project
-----------------------------------------

.. include:: /partials/settings-note.rst

For new installations and upgrades, use an OpenWISP Monitoring version
that includes the `stale metric tag fix
<https://github.com/openwisp/openwisp-monitoring/issues/896>`_. Older
versions can retain outdated location or organization tags on metrics.

You can enable the monitoring integration by including
``openwisp_radius.integrations.monitoring`` in ``INSTALLED_APPS`` of your
Django project's settings as following:

.. code-block:: python

    # In your_project/settings.py

    INSTALLED_APPS.append("openwisp_radius.integrations.monitoring")
    CELERY_BEAT_SCHEDULE.update(
        {
            "write_user_registration_metrics": {
                "task": "openwisp_radius.integrations.monitoring.tasks.write_user_registration_metrics",
                "schedule": timedelta(hours=1),
                "args": None,
                "relative": True,
            },
            "reconcile_radius_accounting": {
                "task": "openwisp_radius.integrations.monitoring.tasks.reconcile_radius_accounting",
                "schedule": timedelta(hours=1),
                "relative": True,
            },
        }
    )

.. note::

    Ensure your Django project is correctly configured to utilize OpenWISP
    Monitoring. For production environments, it is advisable to deploy
    OpenWISP using :doc:`Ansible OpenWISP </ansible/index>` or
    :doc:`Docker OpenWISP </docker/index>`, as they simplify the
    deployment process considerably.

.. important::

    If you are registering a :ref:`"registration method"
    <openwisp_radius_register_registration_method>` in any other Django
    application, then ``openwisp_radius.integrations.monitoring`` should
    come after that app in the ``INSTALLED_APPS``. Otherwise, the
    registration method would not appear in the chart.

Accounting reconciliation runs on its own hourly schedule. Add the
``reconcile_radius_accounting`` entry even if you already schedule
``write_user_registration_metrics``. It dispatches traffic and unique-user
collection independently. Disabling registration metrics or a failed
registration write does not stop traffic updates.

During an upgrade, traffic initialization runs as a migration. Queued
session-closure tasks must finish under the old release, and hourly
collection and cleanup must wait until initialization completes. OpenWISP
RADIUS does not automate this ordering. Traffic from sessions that close
between the old queue draining and the initialization snapshot may be
missing from the chart.

If traffic initialization fails during an upgrade, some open-session
traffic may already have been submitted. Check the cutover failure logs
and investigate the submitted points before retrying the upgrade. Retrying
with a new snapshot without checking can count traffic twice.

Use a shared Django cache accessible to every worker and management
command. A process-local cache is not suitable for production.
