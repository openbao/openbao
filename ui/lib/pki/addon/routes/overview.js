/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Route from '@ember/routing/route';
import { inject as service } from '@ember/service';
import { withConfig } from 'pki/decorators/check-config';
import { hash } from 'rsvp';

export const getCliMessage = (intl, itemsKey) => {
  if (!itemsKey) return intl.t('pki.notConfiguredMessage');

  return intl.t('pki.notConfiguredMessageWithItems', {
    items: intl.t(itemsKey),
  });
};

@withConfig()
export default class PkiOverviewRoute extends Route {
  @service secretMountPath;
  @service auth;
  @service store;
  @service intl;

  async fetchAllCertificates() {
    try {
      return await this.store.query('pki/certificate/base', { backend: this.secretMountPath.currentPath });
    } catch (e) {
      return e.httpStatus;
    }
  }

  async fetchAllRoles() {
    try {
      return await this.store.query('pki/role', { backend: this.secretMountPath.currentPath });
    } catch (e) {
      return e.httpStatus;
    }
  }

  async fetchAllIssuers() {
    try {
      return await this.store.query('pki/issuer', { backend: this.secretMountPath.currentPath });
    } catch (e) {
      return e.httpStatus;
    }
  }

  async model() {
    return hash({
      hasConfig: this.shouldPromptConfig,
      engine: this.modelFor('application'),
      roles: this.fetchAllRoles(),
      issuers: this.fetchAllIssuers(),
      certificates: this.fetchAllCertificates(),
    });
  }

  setupController(controller, resolvedModel) {
    super.setupController(controller, resolvedModel);
    const roles = resolvedModel.roles;
    const certificates = resolvedModel.certificates;

    controller.notConfiguredMessage = getCliMessage(this.intl);

    if (roles?.length) controller.notConfiguredMessage = getCliMessage(this.intl, 'pki.items.roles');
    if (certificates?.length)
      controller.notConfiguredMessage = getCliMessage(this.intl, 'pki.items.certificates');
    if (roles?.length && certificates?.length)
      controller.notConfiguredMessage = getCliMessage(this.intl, 'pki.items.rolesAndCertificates');
  }
}
