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

  groupArray: computed('params', function () {
    return this.params[1];
  }),

  memberId: computed('params', function () {
    return this.params[2];
  }),

  messageArgs(/*model, groupArray, memberId*/) {
    return [...arguments];
  },

  successMessage(model, groupArray, memberId) {
    return this.intl.t('identity.messages.removeMember', { memberId });
  },

  errorMessage(e, model, groupArray, memberId) {
    const error = e.errors ? e.errors.join(' ') : e.message;
    return this.intl.t('identity.messages.removeMemberError', { memberId, error });
  },

  transaction(model, groupArray, memberId) {
    const members = model.get(groupArray);
    model.set(groupArray, members.without(memberId));
    return model.save();
  },
});
