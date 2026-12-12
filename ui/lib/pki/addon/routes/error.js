/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Route from '@ember/routing/route';
import { inject as service } from '@ember/service';

export default class PkiRolesErrorRoute extends Route {
  @service intl;
  @service secretMountPath;

  setupController(controller) {
    super.setupController(...arguments);
    controller.breadcrumbs = [
      { label: this.intl.t('secrets.tabLabel'), route: 'secrets', linkExternal: true },
      {
        label: this.secretMountPath.currentPath,
        route: 'overview',
        models: [this.secretMountPath.currentPath],
      },
    ];
    controller.tabs = [
      { label: this.intl.t('common.overview'), route: 'overview' },
      { label: this.intl.t('pki.roles'), route: 'roles.index' },
      { label: this.intl.t('pki.issuers'), route: 'issuers.index' },
      { label: this.intl.t('pki.keys'), route: 'keys.index' },
      { label: this.intl.t('pki.certificates'), route: 'certificates.index' },
      { label: this.intl.t('pki.tidyLabel'), route: 'tidy.index' },
      { label: this.intl.t('pki.breadcrumbs.configuration'), route: 'configuration.index' },
    ];
    controller.title = this.secretMountPath.currentPath;
  }
}
