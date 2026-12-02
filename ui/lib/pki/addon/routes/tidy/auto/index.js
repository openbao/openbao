import Route from '@ember/routing/route';
import { service } from '@ember/service';

export default class TidyAutoIndexRoute extends Route {
  @service intl;
  @service secretMountPath;
  @service store;

  // inherits model from tidy/auto

  setupController(controller) {
    super.setupController(...arguments);
    controller.breadcrumbs = [
      { label: this.intl.t('secrets.tabLabel'), route: 'secrets', linkExternal: true },
      {
        label: this.secretMountPath.currentPath,
        route: 'overview',
        models: [this.secretMountPath.currentPath],
      },
      {
        label: this.intl.t('pki.tidyLabel'),
        route: 'tidy.index',
        models: [this.secretMountPath.currentPath],
      },
      { label: this.intl.t('pki.breadcrumbs.auto') },
    ];
    controller.title = this.secretMountPath.currentPath;
  }
}
