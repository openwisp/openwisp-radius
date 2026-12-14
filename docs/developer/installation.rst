Developer Installation Instructions
===================================

.. include:: ../partials/developer-docs.rst

The following diagram illustrates the role of the RADIUS module within the
OpenWISP architecture.

.. figure:: /images/architecture/v2/architecture-v2-openwisp-radius.png
    :target: ../../_images/architecture-v2-openwisp-radius.png
    :align: center
    :alt: OpenWISP Architecture: Radius module

    **OpenWISP Architecture: highlighted radius module**

.. important::

    For an enhanced viewing experience, open the image above in a new
    browser tab.

    Refer to :doc:`/general/architecture` for more information.

.. contents:: **Table of Contents**:
    :depth: 2
    :local:

Dependencies
------------

- Python >= 3.11

Installing for Development
--------------------------

Install the system dependencies:

.. code-block:: shell

    sudo apt update
    sudo apt install xmlsec1 gettext \
        sqlite3 \
        # the dependencies below are needed
        # to test the integration with
        # OpenWISP Monitoring
        fping \
        gdal-bin \
        libproj-dev \
        libgeos-dev \
        libspatialite-dev \
        spatialite-bin \
        libsqlite3-mod-spatialite
    # For running E2E Selenium tests (Firefox is the default browser)
    sudo apt install firefox chromium

Fork the `openwisp-radius repository
<https://github.com/openwisp/openwisp-radius>`_ on GitHub, then clone your
fork. Replace ``YOUR_GITHUB_USERNAME`` with your GitHub username:

.. code-block:: shell

    git clone git@github.com:YOUR_GITHUB_USERNAME/openwisp-radius.git

Navigate into the cloned repository:

.. code-block:: shell

    cd openwisp-radius/

Launch Redis (and a timeseries database for the :doc:`integration with
OpenWISP Monitoring </radius/user/radius_monitoring>`):

.. code-block:: shell

    docker compose up -d redis influxdb

To run the monitoring integration tests on InfluxDB 2 instead:

.. code-block:: shell

    docker compose up -d redis influxdb2
    export TIMESERIES_BACKEND=influxdb2

Setup and activate a virtual-environment (we'll be using `virtualenv
<https://pypi.org/project/virtualenv/>`_):

.. code-block:: shell

    python -m virtualenv env
    source env/bin/activate

Make sure that your base python packages are up to date before moving to
the next step:

.. code-block:: shell

    pip install -U pip wheel setuptools

Install development dependencies:

.. code-block:: shell

    pip install -e .[saml,openvpn_status]
    pip install -r requirements-test.txt
    sudo npm install -g prettier

Install WebDriver for Chromium for your browser version from
https://chromedriver.chromium.org/home and Extract ``chromedriver`` to one
of directories from your ``$PATH`` (example: ``~/.local/bin/``).

Create database:

.. code-block:: shell

    cd tests/
    ./manage.py migrate
    ./manage.py createsuperuser

Launch celery worker (for background jobs):

.. code-block:: shell

    celery -A openwisp2 worker -l info

Launch development server:

.. code-block:: shell

    ./manage.py runserver

You can access the admin interface at ``http://127.0.0.1:8000/admin/``.

Run tests with:

.. code-block:: shell

    ./runtests

To run a focused Django test, pass its dotted module, class, or method
path. Run sample app tests separately because they use different models.

Run quality assurance tests with:

.. code-block:: shell

    ./run-qa-checks

Alternative Sources
-------------------

Pypi
~~~~

To install the latest Pypi:

.. code-block:: shell

    pip install openwisp-radius

Github
~~~~~~

To install the latest development version tarball via HTTPs:

.. code-block:: shell

    pip install https://github.com/openwisp/openwisp-radius/tarball/master

Alternatively you can install the latest development version from Git:

.. code-block:: shell

    pip install -e git+https://github.com/openwisp/openwisp-radius#egg=openwisp_radius[saml,openvpn_status]

.. _radius_migrate_existing_freeradius_db:

Migrating an existing freeradius database
-----------------------------------------

If you already have a freeradius 3 database with the default schema, you
should be able to use it with OpenWISP RADIUS (and extended apps) easily:

1. first of all, back up your existing database;
2. configure django to connect to your existing database;
3. fake the first migration (which only replicates the default freeradius
   schema) and then launch the rest of migrations normally, see the
   examples below to see how to do this.

.. code-block:: shell

    ./manage.py migrate --fake openwisp-radius 0001_initial_freeradius
    ./manage.py migrate

Troubleshooting Steps for Common Installation Issues
----------------------------------------------------

If you encounter any issue during installation, run:

.. code-block:: shell

    pip install -e .[saml] -r requirements-test.txt

instead of ``pip install -r requirements-test.txt``
