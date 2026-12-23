/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Base from './_popup-base';
import { computed } from '@ember/object';
import { inject as service } from '@ember/service';

export default Base.extend({
  intl: service(),

  model: computed('params', function () {
    return this.params[0];
  }),

  key: computed('params', function () {
    return this.params[1];
  }),

  messageArgs(model, key) {
    return [model, key];
  },

  successMessage(model, key) {
    return this.intl.t('identity.messages.removeMetadata', { key });
  },
  errorMessage(e, model, key) {
    const error = e.errors ? e.errors.join(' ') : e.message;
    return this.intl.t('identity.messages.removeMetadataError', { key, error });
  },

  transaction(model, key) {
    const metadata = model.metadata;
    delete metadata[key];
    model.set('metadata', { ...metadata });
    return model.save();
  },
});
