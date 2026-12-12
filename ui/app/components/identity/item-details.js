/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import { inject as service } from '@ember/service';
import Component from '@ember/component';

export default Component.extend({
  flashMessages: service(),
  intl: service(),

  actions: {
    enable(model) {
      model.set('disabled', false);

      model
        .save()
        .then(() => {
          this.flashMessages.success(this.intl.t('identity.entityEnabled', { id: model.id }));
        })
        .catch((e) => {
          this.flashMessages.success(
            this.intl.t('identity.entityEnableError', {
              id: model.id,
              error: e.errors.join(' ') || e.message,
            })
          );
        });
    },
  },
});
