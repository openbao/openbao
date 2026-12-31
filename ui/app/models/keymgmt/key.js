/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Model, { attr } from '@ember-data/model';
import { inject as service } from '@ember/service';
import { expandAttributeMeta } from 'vault/utils/field-to-attrs';
import { translateModelFields } from 'vault/utils/translate-model-fields';
import lazyCapabilities, { apiPath } from 'vault/macros/lazy-capabilities';

export const KEY_TYPES = [
  'aes256-gcm96',
  'rsa-2048',
  'rsa-3072',
  'rsa-4096',
  'ecdsa-p256',
  'ecdsa-p384',
  'ecdsa-p521',
];
export default class KeymgmtKeyModel extends Model {
  @service intl;

  @attr('string', {
    labelKey: 'engines.keymgmtUi.keyNameLabel',
    subTextKey: 'engines.keymgmtUi.keyNameSubText',
  })
  name;

  @attr('string')
  backend;

  @attr('string', {
    subTextKey: 'engines.keymgmtUi.keyTypeSubText',
    possibleValues: KEY_TYPES,
    defaultValue: 'rsa-2048',
  })
  type;

  @attr('boolean', {
    labelKey: 'engines.keymgmtUi.allowDeletion',
    defaultValue: false,
  })
  deletionAllowed;

  @attr('number', {
    labelKey: 'engines.keymgmtUi.currentVersion',
  })
  latestVersion;

  @attr('number', {
    defaultValue: 0,
    defaultShownKey: 'engines.keymgmtUi.allVersionsEnabled',
  })
  minEnabledVersion;

  @attr('array')
  versions;

  // The following are calculated in serializer
  @attr('date')
  created;

  @attr('date', {
    defaultShownKey: 'engines.keymgmtUi.notYetRotated',
  })
  lastRotated;

  // The following are from endpoints other than the main read one
  @attr() provider; // string, or object with permissions error
  @attr() distribution;

  icon = 'key';

  get hasVersions() {
    return this.versions.length > 1;
  }

  get createFields() {
    const createFields = ['name', 'type', 'deletionAllowed'];
    return translateModelFields(expandAttributeMeta(this, createFields), this.intl);
  }

  get updateFields() {
    return translateModelFields(
      expandAttributeMeta(this, ['minEnabledVersion', 'deletionAllowed']),
      this.intl
    );
  }
  get showFields() {
    return translateModelFields(
      expandAttributeMeta(this, [
        'name',
        'created',
        'type',
        'deletionAllowed',
        'latestVersion',
        'minEnabledVersion',
        'lastRotated',
      ]),
      this.intl
    );
  }

  get keyTypeOptions() {
    return translateModelFields(expandAttributeMeta(this, ['type']), this.intl)[0];
  }

  get distFields() {
    return [
      {
        name: 'name',
        type: 'string',
        labelKey: 'engines.keymgmtUi.distributedName',
        subTextKey: 'engines.keymgmtUi.distributedNameSubText',
      },
      { name: 'purpose', type: 'string', labelKey: 'engines.keymgmtUi.keyPurpose' },
      {
        name: 'protection',
        type: 'string',
        subTextKey: 'engines.keymgmtUi.protectionSubText',
      },
    ];
  }

  @lazyCapabilities(apiPath`${'backend'}/key/${'id'}`, 'backend', 'id') keyPath;
  @lazyCapabilities(apiPath`${'backend'}/key`, 'backend') keysPath;
  @lazyCapabilities(apiPath`${'backend'}/key/${'id'}/kms`, 'backend', 'id') keyProvidersPath;

  get canCreate() {
    return this.keyPath.get('canCreate');
  }
  get canDelete() {
    return this.keyPath.get('canDelete');
  }
  get canEdit() {
    return this.keyPath.get('canUpdate');
  }
  get canRead() {
    return this.keyPath.get('canRead');
  }
  get canList() {
    return this.keysPath.get('canList');
  }
  get canListProviders() {
    return this.keyProvidersPath.get('canList');
  }
}
