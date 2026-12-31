/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import { helper as buildHelper } from '@ember/component/helper';
import { pluralize } from 'ember-inflector';
import { capitalize } from '@ember/string';

const TABS_FOR_SETTINGS = {
  aws: [
    {
      labelKey: 'access.authMethods.tabs.client',
      routeParams: ['vault.cluster.settings.auth.configure.section', 'client'],
    },
    {
      labelKey: 'access.authMethods.tabs.identityAllowListTidy',
      routeParams: ['vault.cluster.settings.auth.configure.section', 'identity-accesslist'],
    },
    {
      labelKey: 'access.authMethods.tabs.roleTagDenyListTidy',
      routeParams: ['vault.cluster.settings.auth.configure.section', 'roletag-denylist'],
    },
  ],
  azure: [
    {
      labelKey: 'access.authMethods.tabs.configuration',
      routeParams: ['vault.cluster.settings.auth.configure.section', 'configuration'],
    },
  ],
  github: [
    {
      labelKey: 'access.authMethods.tabs.configuration',
      routeParams: ['vault.cluster.settings.auth.configure.section', 'configuration'],
    },
  ],
  gcp: [
    {
      labelKey: 'access.authMethods.tabs.configuration',
      routeParams: ['vault.cluster.settings.auth.configure.section', 'configuration'],
    },
  ],
  jwt: [
    {
      labelKey: 'access.authMethods.tabs.configuration',
      routeParams: ['vault.cluster.settings.auth.configure.section', 'configuration'],
    },
  ],
  oidc: [
    {
      labelKey: 'access.authMethods.tabs.configuration',
      routeParams: ['vault.cluster.settings.auth.configure.section', 'configuration'],
    },
  ],
  kubernetes: [
    {
      labelKey: 'access.authMethods.tabs.configuration',
      routeParams: ['vault.cluster.settings.auth.configure.section', 'configuration'],
    },
  ],
  ldap: [
    {
      labelKey: 'access.authMethods.tabs.configuration',
      routeParams: ['vault.cluster.settings.auth.configure.section', 'configuration'],
    },
  ],
  okta: [
    {
      labelKey: 'access.authMethods.tabs.configuration',
      routeParams: ['vault.cluster.settings.auth.configure.section', 'configuration'],
    },
  ],
  radius: [
    {
      labelKey: 'access.authMethods.tabs.configuration',
      routeParams: ['vault.cluster.settings.auth.configure.section', 'configuration'],
    },
  ],
};

const TABS_FOR_SHOW = {};

export function tabsForAuthSection([model, sectionType = 'authSettings', paths]) {
  let tabs;
  if (sectionType === 'authSettings') {
    tabs = (TABS_FOR_SETTINGS[model.type] || []).slice();
    tabs.push({
      labelKey: 'access.authMethods.tabs.methodOptions',
      routeParams: ['vault.cluster.settings.auth.configure.section', 'options'],
    });
    return tabs;
  }
  if (paths || model.paths) {
    if (model.paths) {
      paths = model.paths.paths.filter((path) => path.navigation);
    }

    // TODO: we're unsure if we actually need compact here
    // but are leaving it just in case OpenAPI ever returns an empty thing
    tabs = paths.compact().map((path) => {
      return {
        // Item names come from the backend schema and are intentionally kept as-is.
        label: capitalize(pluralize(path.itemName)),
        routeParams: ['vault.cluster.access.method.item.list', path.itemType],
      };
    });
  } else {
    tabs = (TABS_FOR_SHOW[model.type] || []).slice();
  }
  tabs.push({
    labelKey: 'access.authMethods.tabs.configuration',
    routeParams: ['vault.cluster.access.method.section', 'configuration'],
  });

  return tabs;
}

export default buildHelper(tabsForAuthSection);
