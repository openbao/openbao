/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import { inject as service } from '@ember/service';
import { computed } from '@ember/object';
import Controller, { inject as controller } from '@ember/controller';
import utils from 'vault/lib/key-utils';
import escapeStringRegexp from 'escape-string-regexp';
import commonPrefix from 'core/utils/common-prefix';
import transitionToSafe from 'vault/utils/transition-to-safe';

export default Controller.extend({
  flashMessages: service(),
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

  queryParams: {
    page: 'page',
    pageFilter: 'pageFilter',
  },

  page: 1,
  pageFilter: null,
  filter: null,
  filterFocused: false,

  isLoading: false,

  filterIsFolder: computed('filter', function () {
    return !!utils.keyIsFolder(this.filter);
  }),

  filterMatchesKey: computed('filter', 'model', 'model.[]', function () {
    const { filter, model: content } = this;
    return !!(content.length && content.find((x) => x.id === filter));
  }),

  firstPartialMatch: computed('filter', 'model', 'model.[]', 'filterMatchesKey', function () {
    const { filter, filterMatchesKey, model: content } = this;
    const re = new RegExp('^' + escapeStringRegexp(filter));
    const matchSet = content.filter((key) => re.test(key.id));
    const match = matchSet[0];

    if (filterMatchesKey || !match) {
      return null;
    }

    const sharedPrefix = commonPrefix(content);
    // if we already are filtering the prefix, then next we want
    // the exact match
    if (filter === sharedPrefix || matchSet.length === 1) {
      return match;
    }
    return { id: sharedPrefix };
  }),

  emptyTitle: computed('baseKey.id', 'filter', 'filterIsFolder', 'intl.locale', function () {
    const id = this.baseKey.id;
    const filter = this.filter;
    if (id === '') {
      return this.intl.t('identity.leases.emptyRoot');
    }
    if (this.filterIsFolder) {
      if (filter === id) {
        return this.intl.t('identity.leases.emptyUnder', { filter });
      } else {
        return this.intl.t('identity.leases.noPrefixMatch', { filter });
      }
    }
    return '';
  }),

  actions: {
    setFilter(val) {
      this.set('filter', val);
    },

    setFilterFocus(bool) {
      this.set('filterFocused', bool);
    },

    refresh() {
      // bubble to the list-route
      this.send('reload');
    },

    revokePrefix(prefix, isForce) {
      const adapter = this.store.adapterFor('lease');
      const method = isForce ? 'forceRevokePrefix' : 'revokePrefix';
      const fn = adapter[method];
      fn.call(adapter, prefix)
        .then(() => {
          return transitionToSafe(this.router, 'vault.cluster.access.leases.list-root').then(() => {
            this.flashMessages.success(this.intl.t('identity.leases.revoked', { prefix }));
          });
        })
        .catch((e) => {
          const errString = e.errors.join('.');
          this.flashMessages.danger(this.intl.t('identity.leases.revokeError', { prefix, error: errString }));
        });
    },
  },
});
