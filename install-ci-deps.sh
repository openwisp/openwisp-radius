#!/bin/bash
# Install host and Python dependencies for the selected CI matrix row.
set -e

if [ "${CI_SYSTEM_DEPS_READY:-0}" != 1 ]; then
    sudo apt update -qq
    sudo apt-get -qq -y install xmlsec1 gettext libharfbuzz-subset0 sqlite3 \
        fping gdal-bin libproj-dev libgeos-dev libspatialite-dev spatialite-bin \
        libsqlite3-mod-spatialite
    if [ "${CI_SYSTEM_DEPS_ONLY:-0}" != 1 ]; then
        sudo npm install -g prettier
    fi
fi
if [ "${CI_SYSTEM_DEPS_ONLY:-0}" = 1 ]; then
    exit 0
fi
if [ "${CI_SYSTEM_DEPS_READY:-0}" = 1 ]; then
    npm install --global --ignore-scripts --prefix "$HOME/.local" prettier
fi

python -m pip install -U pip wheel setuptools
python -m pip install -U -r requirements-test.txt
python -m pip install -e '.[saml,openvpn_status]'
# Test against the Users branch that provides disabled-organization behavior.
python -m pip install --upgrade --force-reinstall --no-deps --no-cache-dir \
    https://github.com/openwisp/openwisp-users/tarball/issues/522-disabled-org
python -m pip install -U "${DJANGO_VERSION:?Set DJANGO_VERSION to a CI matrix value}"
