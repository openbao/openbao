/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import { attr } from '@ember-data/model';
import { inject as service } from '@ember/service';
import { computed } from '@ember/object';

import AuthConfig from '../auth-config';
import { combineFieldGroups } from 'vault/utils/openapi-to-attrs';
import fieldToAttrs from 'vault/utils/field-to-attrs';
import { translateModelFieldGroups } from 'vault/utils/translate-model-fields';

export default AuthConfig.extend({
  intl: service(),
  useOpenAPI: true,
  kubernetesHost: attr('string', {
    helpTextKey: 'access.authConfig.kubernetesHostHelp',
  }),

  kubernetesCaCert: attr('string', {
    editType: 'file',
    helpTextKey: 'access.authConfig.kubernetesCaCertHelp',
  }),

  tokenReviewerJwt: attr('string', {
    helpTextKey: 'access.authConfig.tokenReviewerJwtHelp',
  }),

  pemKeys: attr({
    editType: 'stringArray',
  }),

  fieldGroups: computed('newFields', function () {
    let groups = [
      {
        default: ['kubernetesHost', 'kubernetesCaCert'],
      },
      {
        'Kubernetes Options': ['tokenReviewerJwt', 'pemKeys'],
      },
    ];
    if (this.newFields) {
      groups = combineFieldGroups(groups, this.newFields, []);
    }

    return translateModelFieldGroups(fieldToAttrs(this, groups), this.intl);
  }),
});
