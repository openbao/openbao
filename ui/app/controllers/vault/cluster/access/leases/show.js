/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import { next } from '@ember/runloop';
import { inject as service } from '@ember/service';
import { computed } from '@ember/object';
import Controller, { inject as controller } from '@ember/controller';
import removeRecord from 'vault/utils/remove-record';
import transitionToSafe from 'vault/utils/transition-to-safe';

export default Controller.extend({
  store: service(),
  router: service(),
  intl: service(),
  clusterController: controller('vault.cluster'),

  backendCrumb: computed('clusterController.model.name', 'intl.locale', function () {
    return {
      label: this.intl.t('identity.leases.breadcrumb'),
      text: this.intl.t('identity.leases.breadcrumb'),
      path: 'vault.cluster.access.leases.list-root',
      model: this.clusterController.model.name,
    };
  }),

  flashMessages: service(),

  cleanupModel() {
    const model = this.model;

    if (!model) {
      return;
    }

    if (model.isSaving || model.isDestroyed || model.isDestroying) {
      return;
    }

    // controllers are singletons — always unset
    this.model = null;

    if (typeof model.unloadRecord === 'function') {
      removeRecord(this.store, model);
    }
  },

  actions: {
    revokeLease(model) {
      return model.destroyRecord().then(() => {
        return transitionToSafe(this.router, 'vault.cluster.access.leases.list-root');
      });
    },

    renewLease(model, increment) {
      const adapter = model.store.adapterFor('lease');
      const flash = this.flashMessages;
      adapter
        .renew(model.id, increment?.seconds)
        .then(() => {
          this.send('refreshModel');
          // lol this is terrible, but there's no way to get the promise from the route refresh
          next(() => {
            flash.success(this.intl.t('identity.leases.renewed', { id: model.id }));
          });
        })
        .catch((e) => {
          const errString = e.errors.join('.');
          flash.danger(this.intl.t('identity.leases.renewError', { error: errString }));
        });
    },
  },
});
