/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import { inject as service } from '@ember/service';
import Component from '@ember/component';
import { computed } from '@ember/object';
import { task } from 'ember-concurrency';
import { underscore } from 'vault/helpers/underscore';
import transitionToSafe from 'vault/utils/transition-to-safe';

export default Component.extend({
  store: service(),
  flashMessages: service(),
  router: service(),
  intl: service(),

  // Public API - either 'entity' or 'group'
  // this will determine which adapter is used to make the lookup call
  type: 'entity',

  param: 'alias name',
  paramValue: null,
  aliasMountAccessor: null,

  authMethods: null,

  paramOptions: computed('intl.locale', function () {
    return [
      { value: 'alias name', key: 'aliasName' },
      { value: 'name', key: 'name' },
      { value: 'id', key: 'id' },
      { value: 'alias id', key: 'aliasId' },
    ].map(({ value, key }) => ({
      value,
      label: this.intl.t(`identity.lookup.${key}`),
      placeholder: this.intl.t(`identity.lookup.${key}Placeholder`),
    }));
  }),

  paramPlaceholder: computed('param', 'paramOptions.[]', function () {
    const option = this.paramOptions.find((item) => item.value === this.param);
    return option ? option.placeholder : '';
  }),

  init() {
    this._super(...arguments);
    this.store.findAll('auth-method').then((methods) => {
      this.set('authMethods', methods);
      this.set('aliasMountAccessor', methods[0].accessor);
    });
  },

  adapter() {
    const type = this.type;
    const store = this.store;
    return store.adapterFor(`identity/${type}`);
  },

  data() {
    const { param, paramValue, aliasMountAccessor } = this;
    const data = {};

    data[underscore([param])] = paramValue;
    if (param === 'alias name') {
      data.alias_mount_accessor = aliasMountAccessor;
    }
    return data;
  },

  lookup: task(function* () {
    const flash = this.flashMessages;
    const type = this.type;
    const store = this.store;
    const { param, paramValue } = this;
    const typeLabel = this.intl.t(`identity.types.${type}.singularLower`);
    const typeAccusative = this.intl.t(`identity.types.${type}.accusative`);
    let response;
    try {
      response = yield this.adapter().lookup(store, this.data());
    } catch (err) {
      flash.danger(
        this.intl.t('identity.messages.lookupError', {
          type: typeLabel,
          error: err.message || err.errors.join(''),
        })
      );
      return;
    }
    if (response) {
      return transitionToSafe(this.router, 'vault.cluster.access.identity.show', response.id, 'details');
    } else {
      flash.danger(
        this.intl.t('identity.messages.lookupNotFound', {
          type: typeAccusative,
          param,
          paramValue,
        })
      );
    }
  }),
});
