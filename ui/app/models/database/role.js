/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Model, { attr } from '@ember-data/model';
import { inject as service } from '@ember/service';
import { computed } from '@ember/object';
import { alias } from '@ember/object/computed';
import lazyCapabilities, { apiPath } from 'vault/macros/lazy-capabilities';
import { expandAttributeMeta } from 'vault/utils/field-to-attrs';
import { translateModelFields } from 'vault/utils/translate-model-fields';
import { getRoleFields } from 'vault/utils/database-helpers';

export default Model.extend({
  intl: service(),
  idPrefix: 'role/',
  backend: attr('string', { readOnly: true }),
  name: attr('string', {
    labelKey: 'engines.databaseModel.roleName',
  }),
  database: attr('array', {
    labelKey: 'engines.databaseModel.databaseConnectionName',
    editType: 'searchSelect',
    fallbackComponent: 'string-list',
    models: ['database/connection'],
    selectLimit: 1,
    onlyAllowExisting: true,
    subTextKey: 'engines.databaseModel.databaseConnectionSubText',
  }),
  type: attr('string', {
    labelKey: 'engines.databaseModel.roleType',
    noDefault: true,
    possibleValues: ['static', 'dynamic'],
  }),
  default_ttl: attr({
    editType: 'ttl',
    defaultValue: '1h',
    labelKey: 'engines.databaseModel.defaultTtl',
    helperTextDisabledKey: 'engines.databaseModel.defaultTtlDisabled',
    defaultShownKey: 'engines.databaseModel.engineDefault',
  }),
  max_ttl: attr({
    editType: 'ttl',
    defaultValue: '24h',
    labelKey: 'engines.databaseModel.maxTtl',
    helperTextDisabledKey: 'engines.databaseModel.maxTtlDisabled',
    defaultShownKey: 'engines.databaseModel.engineDefault',
  }),
  username: attr('string', {
    subTextKey: 'engines.databaseModel.databaseUsernameSubText',
  }),
  rotation_period: attr({
    editType: 'ttl',
    defaultValue: '24h',
    helperTextDisabledKey: 'engines.databaseModel.rotationPeriodDisabled',
    helperTextEnabledKey: 'engines.databaseModel.rotationPeriodEnabled',
  }),
  creation_statements: attr('array', {
    editType: 'stringArray',
  }),
  revocation_statements: attr('array', {
    editType: 'stringArray',
    defaultShownKey: 'engines.databaseModel.engineDefault',
  }),
  rotation_statements: attr('array', {
    editType: 'stringArray',
    defaultShownKey: 'engines.databaseModel.engineDefault',
  }),
  rollback_statements: attr('array', {
    editType: 'stringArray',
    defaultShownKey: 'engines.databaseModel.engineDefault',
  }),
  renew_statements: attr('array', {
    editType: 'stringArray',
    defaultShownKey: 'engines.databaseModel.engineDefault',
  }),
  creation_statement: attr('string', {
    editType: 'json',
    allowReset: true,
    theme: 'hashi short',
    defaultShownKey: 'engines.databaseModel.engineDefault',
  }),
  revocation_statement: attr('string', {
    editType: 'json',
    allowReset: true,
    theme: 'hashi short',
    defaultShownKey: 'engines.databaseModel.engineDefault',
  }),

  /* FIELD ATTRIBUTES */
  get fieldAttrs() {
    // Main fields on edit/create form
    const fields = ['name', 'database', 'type'];
    return translateModelFields(expandAttributeMeta(this, fields), this.intl);
  },

  get showFields() {
    let fields = ['name', 'database', 'type'];
    fields = fields.concat(getRoleFields(this.type)).concat(['creation_statements']);
    // elasticsearch does not support revocation statements: https://www.vaultproject.io/api-docs/secret/databases/elasticdb#parameters-1
    if (this.database[0] !== 'elasticsearch') {
      fields = fields.concat(['revocation_statements']);
    }
    return translateModelFields(expandAttributeMeta(this, fields), this.intl);
  },

  roleSettingAttrs: computed(function () {
    // logic for which get displayed is on DatabaseRoleSettingForm
    const allRoleSettingFields = [
      'default_ttl',
      'max_ttl',
      'username',
      'rotation_period',
      'creation_statements',
      'creation_statement', // for editType: JSON
      'revocation_statements',
      'revocation_statement', // only for MongoDB (editType: JSON)
      'rotation_statements',
      'rollback_statements',
      'renew_statements',
    ];
    return translateModelFields(expandAttributeMeta(this, allRoleSettingFields), this.intl);
  }),

  /* CAPABILITIES */
  // only used for secretPath
  path: attr('string', { readOnly: true }),

  secretPath: lazyCapabilities(apiPath`${'backend'}/${'path'}/${'id'}`, 'backend', 'path', 'id'),
  canEditRole: alias('secretPath.canUpdate'),
  canDelete: alias('secretPath.canDelete'),
  dynamicPath: lazyCapabilities(apiPath`${'backend'}/roles/+`, 'backend'),
  canCreateDynamic: alias('dynamicPath.canCreate'),
  staticPath: lazyCapabilities(apiPath`${'backend'}/static-roles/+`, 'backend'),
  canCreateStatic: alias('staticPath.canCreate'),
  credentialPath: lazyCapabilities(apiPath`${'backend'}/creds/${'id'}`, 'backend', 'id'),
  staticCredentialPath: lazyCapabilities(apiPath`${'backend'}/static-creds/${'id'}`, 'backend', 'id'),
  canGenerateCredentials: alias('credentialPath.canRead'),
  canGetCredentials: alias('staticCredentialPath.canRead'),
  databasePath: lazyCapabilities(apiPath`${'backend'}/config/${'database[0]'}`, 'backend', 'database'),
  canUpdateDb: alias('databasePath.canUpdate'),
  rotateRolePath: lazyCapabilities(apiPath`${'backend'}/rotate-role/${'id'}`, 'backend', 'id'),
  canRotateRoleCredentials: alias('rotateRolePath.canUpdate'),
});
