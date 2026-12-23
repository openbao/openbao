/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import { inject as service } from '@ember/service';
import { computed, set } from '@ember/object';
import Component from '@ember/component';
import transitionToSafe from 'vault/utils/transition-to-safe';

const MODEL_TYPES = {
  'ssh-sign': {
    model: 'ssh-sign',
  },
  'ssh-creds': {
    model: 'ssh-otp-credential',
    titleKey: 'engines.generateSshCredentials',
  },
  'aws-creds': {
    model: 'aws-credential',
    titleKey: 'engines.generateAwsCredentials',
    backIsListLink: true,
  },
  'pki-issue': {
    model: 'pki/cert',
    titleKey: 'pki.issueCertificate',
  },
  'pki-sign': {
    model: 'pki-certificate-sign',
    titleKey: 'pki.signCertificate',
  },
};

export default Component.extend({
  store: service(),
  router: service(),
  intl: service(),
  // set on the component
  backendType: null,
  backendPath: null,
  roleName: null,
  action: null,

  model: null,
  loading: false,
  emptyData: '{\n}',

  modelForType() {
    const type = this.options;
    if (type) {
      return type.model;
    }
    // if we don't have a mode for that type then redirect them back to the backend list
    transitionToSafe(this.router, 'vault.cluster.secrets.backend.list-root', this.backendPath);
  },

  options: computed('action', 'backendType', 'intl.locale', function () {
    const action = this.action || 'creds';
    const type = MODEL_TYPES[`${this.backendType}-${action}`];
    if (!type) {
      return type;
    }
    return { ...type, title: this.intl.t(type.titleKey) };
  }),

  init() {
    this._super(...arguments);
    this.createOrReplaceModel();
  },

  willDestroy() {
    if (!this.model.isDestroyed && !this.model.isDestroying) {
      this.model.unloadRecord();
    }
    this._super(...arguments);
  },

  createOrReplaceModel() {
    const modelType = this.modelForType();
    const model = this.model;
    const roleName = this.roleName;
    const backendPath = this.backendPath;
    if (!modelType) {
      return;
    }
    if (model) {
      model.unloadRecord();
    }
    const attrs = {
      role: {
        backend: backendPath,
        name: roleName,
      },
      id: `${backendPath}-${roleName}`,
    };
    const newModel = this.store.createRecord(modelType, attrs);
    this.set('model', newModel);
  },

  actions: {
    create() {
      const model = this.model;
      this.set('loading', true);
      this.model
        .save()
        .then(() => {
          model.set('hasGenerated', true);
        })
        .catch((error) => {
          throw error;
        })
        .finally(() => {
          this.set('loading', false);
        });
    },

    codemirrorUpdated(attr, val, codemirror) {
      codemirror.performLint();
      const hasErrors = codemirror.state.lint.marked.length > 0;

      if (!hasErrors) {
        set(this.model, attr, JSON.parse(val));
      }
    },

    newModel() {
      this.createOrReplaceModel();
    },
  },
});
