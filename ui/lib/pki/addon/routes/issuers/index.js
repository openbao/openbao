/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Route from '@ember/routing/route';
import { inject as service } from '@ember/service';

export default class PkiIssuersListRoute extends Route {
  @service intl;
  @service store;
  @service secretMountPath;

  model() {
    return this.store
      .query('pki/issuer', { backend: this.secretMountPath.currentPath, isListView: true })
      .then((issuersModel) => {
        return { issuersModel, parentModel: this.modelFor('issuers') };
      })
      .catch((err) => {
        if (err.httpStatus === 404) {
          return { parentModel: this.modelFor('issuers') };
        } else {
          throw err;
        }
      });
  }

  setupController(controller, resolvedModel) {
    super.setupController(controller, resolvedModel);
    controller.breadcrumbs = [
      { label: this.intl.t('secrets.tabLabel'), route: 'secrets', linkExternal: true },
      {
        label: this.secretMountPath.currentPath,
        route: 'overview',
        models: [this.secretMountPath.currentPath],
      },
      {
        label: this.intl.t('pki.issuers'),
        route: 'issuers.index',
        models: [this.secretMountPath.currentPath],
      },
    ];
    controller.notConfiguredMessage = this.intl.t('pki.notConfiguredMessage');
  }
}
