/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Model, { attr } from '@ember-data/model';
import { inject as service } from '@ember/service';
import { alias } from '@ember/object/computed';
import { computed } from '@ember/object';
import lazyCapabilities, { apiPath } from 'vault/macros/lazy-capabilities';
import { expandAttributeMeta } from 'vault/utils/field-to-attrs';
import { translateModelFields } from 'vault/utils/translate-model-fields';

const CREDENTIAL_TYPES = [
  {
    value: 'iam_user',
    displayNameKey: 'engines.awsUi.iamUser',
  },
  {
    value: 'assumed_role',
    displayNameKey: 'engines.awsUi.assumedRole',
  },
  {
    value: 'federation_token',
    displayNameKey: 'engines.awsUi.federationToken',
  },
];
export default Model.extend({
  intl: service(),
  backend: attr('string', {
    readOnly: true,
  }),
  name: attr('string', {
    labelKey: 'engines.awsUi.roleName',
    readOnly: true,
  }),
  // credentialTypes are for backwards compatibility.
  // we use this to populate "credentialType" in
  // the serializer. if there is more than one, the
  // show and edit pages will show a warning
  credentialTypes: attr('array', {
    readOnly: true,
  }),
  credentialType: attr('string', {
    defaultValue: 'iam_user',
    possibleValues: CREDENTIAL_TYPES,
  }),
  roleArns: attr({
    editType: 'stringArray',
    labelKey: 'engines.awsUi.roleArns',
  }),
  policyArns: attr({
    editType: 'stringArray',
    labelKey: 'engines.awsUi.policyArns',
  }),
  policyDocument: attr('string', {
    editType: 'json',
    helpTextKey: 'engines.awsUi.policyHelp',
    // Cannot have a default_value on policy_document because in some cases AWS expects this value to be empty.
  }),
  fields: computed('credentialType', function () {
    const credentialType = this.credentialType;
    const keysForType = {
      iam_user: ['name', 'credentialType', 'policyArns', 'policyDocument'],
      assumed_role: ['name', 'credentialType', 'roleArns', 'policyDocument'],
      federation_token: ['name', 'credentialType', 'policyDocument'],
    };

    return translateModelFields(expandAttributeMeta(this, keysForType[credentialType]), this.intl);
  }),
  updatePath: lazyCapabilities(apiPath`${'backend'}/roles/${'id'}`, 'backend', 'id'),
  canDelete: alias('updatePath.canDelete'),
  canEdit: alias('updatePath.canUpdate'),
  canRead: alias('updatePath.canRead'),

  generatePath: lazyCapabilities(apiPath`${'backend'}/creds/${'id'}`, 'backend', 'id'),
  canGenerate: alias('generatePath.canUpdate'),
});
