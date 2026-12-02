/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import { inject as service } from '@ember/service';
import Controller from '@ember/controller';
import { computed } from '@ember/object';
import escapeStringRegexp from 'escape-string-regexp';
import commonPrefix from 'core/utils/common-prefix';

export default Controller.extend({
  flashMessages: service(),
  intl: service(),
  queryParams: {
    page: 'page',
    pageFilter: 'pageFilter',
  },

  page: 1,
  pageFilter: null,
  filter: null,
  filterFocused: false,

  isLoading: false,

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

    delete(model) {
      const type = this.intl.t(`identity.types.${model.identityType}.singularLower`);
      const id = model.id;
      return model
        .destroyRecord()
        .then(() => {
          this.send('reload');
          this.flashMessages.success(this.intl.t('identity.deleted', { type, id }));
        })
        .catch((e) => {
          this.flashMessages.success(
            this.intl.t('identity.messages.deleteError', {
              type,
              id,
              error: e.errors.join(' ') || e.message,
            })
          );
        });
    },

    toggleDisabled(model) {
      const isEnabling = model.disabled;
      const id = model.id;
      model.toggleProperty('disabled');

      model
        .save()
        .then(() => {
          this.flashMessages.success(
            this.intl.t(isEnabling ? 'identity.entityEnabled' : 'identity.entityDisabled', { id })
          );
        })
        .catch((e) => {
          this.flashMessages.success(
            this.intl.t(isEnabling ? 'identity.entityEnableError' : 'identity.entityDisableError', {
              id,
              error: e.errors.join(' ') || e.message,
            })
          );
        });
    },
    reloadRecord(model) {
      model.reload();
    },
  },
});
