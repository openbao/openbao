/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import { computed } from '@ember/object';
import { inject as service } from '@ember/service';
import Base from './_popup-base';

export default Base.extend({
  intl: service(),

  model: computed('params', function () {
    return this.params[0];
  }),

  policyName: computed('params', function () {
    return this.params[1];
  }),

  messageArgs(model, policyName) {
    return [model, policyName];
  },

  successMessage(model, policyName) {
    return this.intl.t('identity.messages.removePolicy', { policyName, id: model.id });
  },

  errorMessage(e, model, policyName) {
    const error = e.errors ? e.errors.join(' ') : e.message;
    return this.intl.t('identity.messages.removePolicyError', { policyName, error });
  },

  transaction(model, policyName) {
    const policies = model.policies;
    model.set('policies', policies.without(policyName));
    return model.save();
  },
});
