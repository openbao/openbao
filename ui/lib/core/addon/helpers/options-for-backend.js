/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Helper from '@ember/component/helper';
import { inject as service } from '@ember/service';
import { capitalize } from '@ember/string';

// TODO move all pki related logic to its ember engine
// then we can remove use of SecretListHeader there, and use self-managed component like TabPageHeader in k8

const DEFAULT_DISPLAY = {
  searchPlaceholderKey: 'engines.backendOptions.filterSecrets',
  item: 'secret',
  itemLabelKey: 'engines.backendOptions.item.secret',
  itemPluralKey: 'engines.backendOptions.item.secretPlural',
  createKey: 'engines.backendOptions.create.secret',
  navigateTree: true,
  editComponent: 'secret-edit',
  listItemPartial: 'secret-list/item',
};

const PKI_ENGINE_BACKEND = {
  displayName: 'PKI',
  navigateTree: false,
  tabs: [
    {
      labelKey: 'engines.backendOptions.tabs.overview',
      link: 'overview',
    },
    {
      labelKey: 'engines.backendOptions.tabs.roles',
      link: 'roles',
    },
    {
      labelKey: 'engines.backendOptions.tabs.issuers',
      link: 'issuers',
    },
    {
      labelKey: 'engines.backendOptions.tabs.keys',
      link: 'keys',
    },
    {
      labelKey: 'engines.backendOptions.tabs.certificates',
      link: 'certificates',
    },
    {
      labelKey: 'engines.backendOptions.tabs.tidy',
      link: 'tidy',
    },
    {
      labelKey: 'engines.backendOptions.tabs.configuration',
      link: 'configuration',
    },
  ],
};
const SECRET_BACKENDS = {
  aws: {
    displayName: 'AWS',
    searchPlaceholderKey: 'engines.backendOptions.filterRoles',
    item: 'role',
    itemLabelKey: 'engines.backendOptions.item.role',
    itemPluralKey: 'engines.backendOptions.item.rolePlural',
    createKey: 'engines.backendOptions.create.role',
    navigateTree: false,
    editComponent: 'role-aws-edit',
    listItemPartial: 'secret-list/aws-role-item',
  },
  ssh: {
    displayName: 'SSH',
    searchPlaceholderKey: 'engines.backendOptions.filterRoles',
    item: 'role',
    itemLabelKey: 'engines.backendOptions.item.role',
    itemPluralKey: 'engines.backendOptions.item.rolePlural',
    createKey: 'engines.backendOptions.create.role',
    navigateTree: false,
    editComponent: 'role-ssh-edit',
    listItemPartial: 'secret-list/ssh-role-item',
  },
  database: {
    displayName: 'Database',
    displayNameKey: 'engines.databaseSingular',
    navigateTree: false,
    listItemPartial: 'secret-list/database-list-item',
    hasOverview: true,
    tabs: [
      {
        name: 'connection',
        labelKey: 'engines.backendOptions.tabs.connections',
        searchPlaceholderKey: 'engines.backendOptions.filterConnections',
        item: 'connection',
        itemLabelKey: 'engines.backendOptions.item.connection',
        itemPluralKey: 'engines.backendOptions.item.connectionPlural',
        createKey: 'engines.backendOptions.create.connection',
        editComponent: 'database-connection',
        checkCapabilitiesPath: 'config',
      },
      {
        name: 'role',
        modelPrefix: 'role/',
        labelKey: 'engines.backendOptions.tabs.roles',
        searchPlaceholderKey: 'engines.backendOptions.filterRoles',
        item: 'role',
        itemLabelKey: 'engines.backendOptions.item.role',
        itemPluralKey: 'engines.backendOptions.item.rolePlural',
        createKey: 'engines.backendOptions.create.role',
        tab: 'role',
        editComponent: 'database-role-edit',
        checkCapabilitiesPath: 'roles',
      },
    ],
  },
  keymgmt: {
    displayName: 'Key Management',
    displayNameKey: 'engines.keymgmt',
    navigateTree: false,
    listItemPartial: 'secret-list/item',
    tabs: [
      {
        name: 'key',
        labelKey: 'engines.backendOptions.tabs.keys',
        searchPlaceholderKey: 'engines.backendOptions.filterKeys',
        item: 'key',
        itemLabelKey: 'engines.backendOptions.item.key',
        itemPluralKey: 'engines.backendOptions.item.keyPlural',
        createKey: 'engines.backendOptions.create.key',
        editComponent: 'keymgmt/key-edit',
      },
      {
        name: 'provider',
        modelPrefix: 'provider/',
        labelKey: 'engines.backendOptions.tabs.providers',
        searchPlaceholderKey: 'engines.backendOptions.filterProviders',
        item: 'provider',
        itemLabelKey: 'engines.backendOptions.item.provider',
        itemPluralKey: 'engines.backendOptions.item.providerPlural',
        createKey: 'engines.backendOptions.create.provider',
        tab: 'provider',
        editComponent: 'keymgmt/provider-edit',
      },
    ],
  },
  transform: {
    displayName: 'Transformation',
    displayNameKey: 'engines.transformation',
    navigateTree: false,
    listItemPartial: 'secret-list/transform-list-item',
    firstStepKey: 'engines.backendOptions.firstStep.transform',
    tabs: [
      {
        name: 'transformations',
        labelKey: 'engines.backendOptions.tabs.transformations',
        searchPlaceholderKey: 'engines.backendOptions.filterTransformations',
        item: 'transformation',
        itemLabelKey: 'engines.backendOptions.item.transformation',
        itemPluralKey: 'engines.backendOptions.item.transformationPlural',
        createKey: 'engines.backendOptions.create.transformation',
        editComponent: 'transformation-edit',
        listItemPartial: 'secret-list/transform-transformation-item',
      },
      {
        name: 'role',
        modelPrefix: 'role/',
        labelKey: 'engines.backendOptions.tabs.roles',
        searchPlaceholderKey: 'engines.backendOptions.filterRoles',
        item: 'role',
        itemLabelKey: 'engines.backendOptions.item.role',
        itemPluralKey: 'engines.backendOptions.item.rolePlural',
        createKey: 'engines.backendOptions.create.role',
        tab: 'role',
        editComponent: 'transform-role-edit',
      },
      {
        name: 'template',
        modelPrefix: 'template/',
        labelKey: 'engines.backendOptions.tabs.templates',
        searchPlaceholderKey: 'engines.backendOptions.filterTemplates',
        item: 'template',
        itemLabelKey: 'engines.backendOptions.item.template',
        itemPluralKey: 'engines.backendOptions.item.templatePlural',
        createKey: 'engines.backendOptions.create.template',
        tab: 'template',
        editComponent: 'transform-template-edit',
      },
      {
        name: 'alphabet',
        modelPrefix: 'alphabet/',
        labelKey: 'engines.backendOptions.tabs.alphabets',
        searchPlaceholderKey: 'engines.backendOptions.filterAlphabets',
        item: 'alphabet',
        itemLabelKey: 'engines.backendOptions.item.alphabet',
        itemPluralKey: 'engines.backendOptions.item.alphabetPlural',
        createKey: 'engines.backendOptions.create.alphabet',
        tab: 'alphabet',
        editComponent: 'alphabet-edit',
      },
    ],
  },
  transit: {
    searchPlaceholderKey: 'engines.backendOptions.filterKeys',
    item: 'key',
    itemLabelKey: 'engines.backendOptions.item.key',
    itemPluralKey: 'engines.backendOptions.item.keyPlural',
    createKey: 'engines.backendOptions.create.encryptionKey',
    navigateTree: false,
    editComponent: 'transit-edit',
    listItemPartial: 'secret-list/item',
    firstStepKey: 'engines.backendOptions.firstStep.transit',
  },
};

export function optionsForBackend(backend, tab, isEngine, intl) {
  let selected = SECRET_BACKENDS[backend];
  if (backend === 'pki' && isEngine) {
    selected = PKI_ENGINE_BACKEND;
  }

  let backendOptions;
  if (selected && selected.tabs) {
    const tabData =
      selected.tabs.find((x) => x.name === tab) ||
      selected.tabs.find((x) => x.modelPrefix === tab) ||
      selected.tabs[0];
    backendOptions = { ...selected, ...tabData };
  } else if (selected) {
    backendOptions = selected;
  } else {
    backendOptions = {
      ...DEFAULT_DISPLAY,
      displayName: backend === 'kv' ? 'KV' : capitalize(backend),
    };
  }
  return localizeOptions(backendOptions, intl);
}

function localizeOptions(options, intl) {
  if (!intl) return options;

  const localized = { ...options };
  if (localized.searchPlaceholderKey) {
    localized.searchPlaceholder = intl.t(localized.searchPlaceholderKey);
  }
  if (localized.createKey) {
    localized.create = intl.t(localized.createKey);
  }
  if (localized.firstStepKey) {
    localized.firstStep = intl.t(localized.firstStepKey);
  }
  if (localized.itemLabelKey) {
    localized.itemLabel = intl.t(localized.itemLabelKey);
  }
  if (localized.itemPluralKey) {
    localized.itemPlural = intl.t(localized.itemPluralKey);
  }
  if (localized.tabs) {
    localized.tabs = localized.tabs.map((tab) => {
      if (!tab.labelKey) return tab;
      return { ...tab, label: intl.t(tab.labelKey) };
    });
  }
  return localized;
}

export default class OptionsForBackendHelper extends Helper {
  @service intl;

  compute([backend, tab, isEngine]) {
    // read locale so the helper recomputes when the language changes
    this.intl.locale; // eslint-disable-line no-unused-expressions
    return optionsForBackend(backend, tab, isEngine, this.intl);
  }
}
