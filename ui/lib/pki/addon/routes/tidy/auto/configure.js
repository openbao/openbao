import Route from '@ember/routing/route';
import { inject as service } from '@ember/service';
import { withConfirmLeave } from 'core/decorators/confirm-leave';

@withConfirmLeave()
export default class PkiTidyAutoConfigureRoute extends Route {
  @service intl;
  @service store;
  @service secretMountPath;

  // inherits model from tidy/auto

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
        label: this.intl.t('pki.breadcrumbs.configuration'),
        route: 'configuration.index',
        models: [this.secretMountPath.currentPath],
      },
      { label: this.intl.t('pki.tidyLabel'), route: 'tidy', models: [this.secretMountPath.currentPath] },
      {
        label: this.intl.t('pki.breadcrumbs.auto'),
        route: 'tidy.auto',
        models: [this.secretMountPath.currentPath],
      },
      { label: this.intl.t('pki.breadcrumbs.configure') },
    ];
  }
}
