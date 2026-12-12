/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Model, { attr } from '@ember-data/model';
import { inject as service } from '@ember/service';
import { computed } from '@ember/object';
import { alias, or } from '@ember/object/computed';
import lazyCapabilities, { apiPath } from 'vault/macros/lazy-capabilities';
import fieldToAttrs, { expandAttributeMeta } from 'vault/utils/field-to-attrs';
import { translateModelFields, translateModelFieldGroups } from 'vault/utils/translate-model-fields';
import { AVAILABLE_PLUGIN_TYPES } from '../../utils/database-helpers';

/**
 * fieldsToGroups helper fn
 * @param {array} arr any subset of "fields" from AVAILABLE_PLUGIN_TYPES
 * @param {*} key item by which to group the fields. If item has no group it will be under "default"
 * @returns array of objects where the key is default or the name of the option group, and the value is an array of attr names
 */
const fieldsToGroups = function (arr, key = 'subgroup') {
  const fieldGroups = [];
  const byGroup = arr.reduce(function (rv, x) {
    (rv[x[key]] = rv[x[key]] || []).push(x);
    return rv;
  }, {});
  Object.keys(byGroup).forEach((key) => {
    const attrsArray = byGroup[key].map((obj) => obj.attr);
    const group = key === 'undefined' ? 'default' : key;
    fieldGroups.push({ [group]: attrsArray });
  });
  return fieldGroups;
};

export default Model.extend({
  intl: service(),
  backend: attr('string', {
    readOnly: true,
  }),
  // required
  name: attr('string', {
    labelKey: 'engines.databaseModel.connectionName',
  }),
  plugin_name: attr('string', {
    labelKey: 'engines.databaseModel.databasePlugin',
    possibleValues: AVAILABLE_PLUGIN_TYPES,
    noDefault: true,
  }),

  // standard
  verify_connection: attr('boolean', {
    labelKey: 'engines.databaseModel.connectionVerified',
    defaultValue: true,
  }),
  allowed_roles: attr('array', {
    readOnly: true,
  }),
  password_policy: attr('string', {
    labelKey: 'engines.databaseModel.customPasswordPolicy',
    editType: 'optionalText',
    subTextKey: 'engines.databaseModel.customPasswordPolicyHelp',
    defaultSubTextKey: 'engines.databaseModel.customPasswordPolicyDefaultHelp',
    defaultShownKey: 'engines.databaseModel.engineDefault',
    docLink: '/docs/concepts/password-policies',
  }),

  // common fields
  connection_url: attr('string', {
    labelKey: 'engines.databaseModel.connectionUrl',
    subTextKey: 'engines.databaseModel.connectionUrlSubText',
  }),
  url: attr('string', {
    labelKey: 'engines.databaseModel.url',
    subTextKey: 'engines.databaseModel.urlSubText',
  }),
  username: attr('string', {
    subTextKey: 'engines.databaseModel.usernameSubText',
  }),
  password: attr('string', {
    subTextKey: 'engines.databaseModel.passwordSubText',
    editType: 'password',
  }),

  // optional
  ca_cert: attr('string', {
    labelKey: 'engines.databaseModel.caCertificate',
    subTextKey: 'engines.databaseModel.caCertificateSubText',
  }),
  ca_path: attr('string', {
    labelKey: 'engines.databaseModel.caPath',
    subTextKey: 'engines.databaseModel.caPathSubText',
  }),
  client_cert: attr('string', {
    labelKey: 'engines.databaseModel.clientCertificate',
    subTextKey: 'engines.databaseModel.clientCertificateSubText',
  }),
  client_key: attr('string', {
    subTextKey: 'engines.databaseModel.clientCertificateKeySubText',
  }),
  hosts: attr('string', {}),
  host: attr('string', {}),
  port: attr('string', {}),
  write_concern: attr('string', {
    subTextKey: 'engines.databaseModel.writeConcernSubText',
    allowReset: true,
    editType: 'json',
    theme: 'hashi short',
    defaultShownKey: 'engines.databaseModel.engineDefault',
  }),
  username_template: attr('string', {
    editType: 'optionalText',
    subTextKey: 'engines.databaseModel.usernameTemplateSubText',
    defaultSubTextKey: 'engines.databaseModel.usernameTemplateDefaultSubText',
    docLink: '/docs/concepts/username-templating',
    defaultShownKey: 'engines.databaseModel.engineDefault',
  }),
  max_open_connections: attr('number', {
    defaultValue: 4,
  }),
  max_idle_connections: attr('number', {
    defaultValue: 0,
  }),
  max_connection_lifetime: attr('string', {
    defaultValue: '0s',
  }),
  insecure: attr('boolean', {
    labelKey: 'engines.databaseModel.disableSsl',
    defaultValue: false,
  }),
  tls: attr('string', {
    labelKey: 'engines.databaseModel.tlsCertificateKey',
    helpTextKey: 'engines.databaseModel.tlsCertificateKeyHelp',
    editType: 'file',
  }),
  tls_ca: attr('string', {
    labelKey: 'engines.databaseModel.tlsCa',
    helpTextKey: 'engines.databaseModel.tlsCaHelp',
    editType: 'file',
  }),
  tls_server_name: attr('string', {
    labelKey: 'engines.databaseModel.tlsServerName',
    subTextKey: 'engines.databaseModel.tlsServerNameSubText',
  }),
  root_rotation_statements: attr({
    subTextKey: 'engines.databaseModel.rootRotationStatementsSubText',
    editType: 'stringArray',
    defaultShownKey: 'engines.databaseModel.engineDefault',
  }),

  isAvailablePlugin: computed('plugin_name', function () {
    return !!AVAILABLE_PLUGIN_TYPES.find((a) => a.value === this.plugin_name);
  }),

  showAttrs: computed('plugin_name', function () {
    const fields = AVAILABLE_PLUGIN_TYPES.find((a) => a.value === this.plugin_name)
      .fields.filter((f) => f.show !== false)
      .map((f) => f.attr);
    fields.push('allowed_roles');
    return translateModelFields(expandAttributeMeta(this, fields), this.intl);
  }),

  fieldAttrs: computed('plugin_name', function () {
    // for both create and edit fields
    let fields = ['plugin_name', 'name', 'connection_url', 'verify_connection', 'password_policy'];
    if (this.plugin_name) {
      fields = AVAILABLE_PLUGIN_TYPES.find((a) => a.value === this.plugin_name)
        .fields.filter((f) => !f.group)
        .map((field) => field.attr);
    }
    return translateModelFields(expandAttributeMeta(this, fields), this.intl);
  }),

  pluginFieldGroups: computed('plugin_name', function () {
    if (!this.plugin_name) {
      return null;
    }
    const pluginFields = AVAILABLE_PLUGIN_TYPES.find((a) => a.value === this.plugin_name).fields.filter(
      (f) => f.group === 'pluginConfig'
    );
    const groups = fieldsToGroups(pluginFields, 'subgroup');
    return translateModelFieldGroups(fieldToAttrs(this, groups), this.intl);
  }),

  statementFields: computed('plugin_name', function () {
    if (!this.plugin_name) {
      return translateModelFields(expandAttributeMeta(this, ['root_rotation_statements']), this.intl);
    }
    const fields = AVAILABLE_PLUGIN_TYPES.find((a) => a.value === this.plugin_name)
      .fields.filter((f) => f.group === 'statements')
      .map((field) => field.attr);
    return translateModelFields(expandAttributeMeta(this, fields), this.intl);
  }),

  /* CAPABILITIES */
  editConnectionPath: lazyCapabilities(apiPath`${'backend'}/config/${'id'}`, 'backend', 'id'),
  canEdit: alias('editConnectionPath.canUpdate'),
  canDelete: alias('editConnectionPath.canDelete'),
  resetConnectionPath: lazyCapabilities(apiPath`${'backend'}/reset/${'id'}`, 'backend', 'id'),
  canReset: or('resetConnectionPath.canUpdate', 'resetConnectionPath.canCreate'),
  rotateRootPath: lazyCapabilities(apiPath`${'backend'}/rotate-root/${'id'}`, 'backend', 'id'),
  canRotateRoot: or('rotateRootPath.canUpdate', 'rotateRootPath.canCreate'),
  rolePath: lazyCapabilities(apiPath`${'backend'}/role/*`, 'backend'),
  staticRolePath: lazyCapabilities(apiPath`${'backend'}/static-role/*`, 'backend'),
  canAddRole: or('rolePath.canCreate', 'staticRolePath.canCreate'),
});
