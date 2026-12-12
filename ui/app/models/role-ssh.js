/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Model, { attr } from '@ember-data/model';
import { inject as service } from '@ember/service';
import { alias } from '@ember/object/computed';
import { computed } from '@ember/object';
import fieldToAttrs, { expandAttributeMeta } from 'vault/utils/field-to-attrs';
import { translateModelFields, translateModelFieldGroups } from 'vault/utils/translate-model-fields';
import lazyCapabilities, { apiPath } from 'vault/macros/lazy-capabilities';

// these arrays define the order in which the fields will be displayed
// see
// https://github.com/openbao/openbao/blob/main/internal/builtin/logical/ssh/path_roles.go#L542 for list of fields for each key type
const OTP_FIELDS = [
  'name',
  'keyType',
  'defaultUser',
  'adminUser',
  'port',
  'allowedUsers',
  'cidrList',
  'excludeCidrList',
];
const CA_FIELDS = [
  'name',
  'keyType',
  'allowUserCertificates',
  'allowHostCertificates',
  'defaultUser',
  'allowedUsers',
  'allowedUsersTemplate',
  'allowedDomains',
  'allowedDomainsTemplate',
  'ttl',
  'maxTtl',
  'allowedCriticalOptions',
  'defaultCriticalOptions',
  'allowedExtensions',
  'defaultExtensions',
  'allowBareDomains',
  'allowSubdomains',
  'allowUserKeyIds',
  'keyIdFormat',
  'notBeforeDuration',
  'algorithmSigner',
];

export default Model.extend({
  intl: service(),
  useOpenAPI: true,
  getHelpUrl: function (backend) {
    return `/v1/${backend}/roles/example?help=1`;
  },
  zeroAddress: attr('boolean', {
    readOnly: true,
  }),
  backend: attr('string', {
    readOnly: true,
  }),
  name: attr('string', {
    labelKey: 'engines.sshUi.roleName',
    fieldValue: 'name',
    readOnly: true,
  }),
  keyType: attr('string', {
    possibleValues: ['ca', 'otp'], //overriding the API which also lists 'dynamic' as a type though it is deprecated
  }),
  adminUser: attr('string', {
    helpTextKey: 'engines.sshUi.fields.adminUser',
  }),
  defaultUser: attr('string', {
    helpTextKey: 'engines.sshUi.fields.defaultUser',
  }),
  allowedUsers: attr('string', {
    helpTextKey: 'engines.sshUi.fields.allowedUsers',
  }),
  allowedUsersTemplate: attr('boolean', {
    helpTextKey: 'engines.sshUi.fields.allowedUsersTemplate',
  }),
  allowedDomains: attr('string', {
    helpTextKey: 'engines.sshUi.fields.allowedDomains',
  }),
  allowedDomainsTemplate: attr('boolean', {
    helpTextKey: 'engines.sshUi.fields.allowedDomainsTemplate',
  }),
  cidrList: attr('string', {
    helpTextKey: 'engines.sshUi.fields.cidrList',
  }),
  excludeCidrList: attr('string', {
    helpTextKey: 'engines.sshUi.fields.excludeCidrList',
  }),
  port: attr('number', {
    helpTextKey: 'engines.sshUi.fields.port',
  }),
  allowedCriticalOptions: attr('string', {
    helpTextKey: 'engines.sshUi.fields.allowedCriticalOptions',
  }),
  defaultCriticalOptions: attr('object', {
    helpTextKey: 'engines.sshUi.fields.defaultCriticalOptions',
  }),
  allowedExtensions: attr('string', {
    helpTextKey: 'engines.sshUi.fields.allowedExtensions',
  }),
  defaultExtensions: attr('object', {
    helpTextKey: 'engines.sshUi.fields.defaultExtensions',
  }),
  allowUserCertificates: attr('boolean', {
    helpTextKey: 'engines.sshUi.fields.allowUserCertificates',
  }),
  allowHostCertificates: attr('boolean', {
    helpTextKey: 'engines.sshUi.fields.allowHostCertificates',
  }),
  allowBareDomains: attr('boolean', {
    helpTextKey: 'engines.sshUi.fields.allowBareDomains',
  }),
  allowSubdomains: attr('boolean', {
    helpTextKey: 'engines.sshUi.fields.allowSubdomains',
  }),
  allowUserKeyIds: attr('boolean', {
    helpTextKey: 'engines.sshUi.fields.allowUserKeyIds',
  }),
  keyIdFormat: attr('string', {
    helpTextKey: 'engines.sshUi.fields.keyIdFormat',
  }),
  algorithmSigner: attr('string', {
    helpTextKey: 'engines.sshUi.fields.algorithmSigner',
    possibleValues: ['default', 'ssh-rsa', 'rsa-sha2-256', 'rsa-sha2-512'],
  }),

  showFields: computed('keyType', function () {
    const keyType = this.keyType;
    const keys = keyType === 'ca' ? CA_FIELDS.slice(0) : OTP_FIELDS.slice(0);
    return translateModelFields(expandAttributeMeta(this, keys), this.intl);
  }),

  fieldGroups: computed('keyType', function () {
    const numRequired = this.keyType === 'otp' ? 3 : 4;
    const fields = this.keyType === 'otp' ? [...OTP_FIELDS] : [...CA_FIELDS];
    const defaultFields = fields.splice(0, numRequired);
    const groups = [
      { default: defaultFields },
      {
        Options: [...fields],
      },
    ];
    return translateModelFieldGroups(fieldToAttrs(this, groups), this.intl);
  }),

  updatePath: lazyCapabilities(apiPath`${'backend'}/roles/${'id'}`, 'backend', 'id'),
  canDelete: alias('updatePath.canDelete'),
  canEdit: alias('updatePath.canUpdate'),
  canRead: alias('updatePath.canRead'),

  generatePath: lazyCapabilities(apiPath`${'backend'}/creds/${'id'}`, 'backend', 'id'),
  canGenerate: alias('generatePath.canUpdate'),

  signPath: lazyCapabilities(apiPath`${'backend'}/sign/${'id'}`, 'backend', 'id'),
  canSign: alias('signPath.canUpdate'),

  zeroAddressPath: lazyCapabilities(apiPath`${'backend'}/config/zeroaddress`, 'backend'),
  canEditZeroAddress: alias('zeroAddressPath.canUpdate'),
});
