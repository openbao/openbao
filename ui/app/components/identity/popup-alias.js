/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import { inject as service } from '@ember/service';
import Base from './_popup-base';

export default Base.extend({
  intl: service(),

  messageArgs(model) {
    const type = model.identityType;
    const id = model.id;
    return [type, id];
  },

  successMessage(type, id) {
    return this.intl.t('identity.deleted', {
      type: this.intl.t(`identity.types.${type}.singularLower`),
      id,
    });
  },

  errorMessage(e, type, id) {
    const error = e.errors ? e.errors.join(' ') : e.message;
    return this.intl.t('identity.messages.deleteError', {
      type: this.intl.t(`identity.types.${type}.singularLower`),
      id,
      error,
    });
  },

  transaction(model) {
    return model.destroyRecord();
  },
});
