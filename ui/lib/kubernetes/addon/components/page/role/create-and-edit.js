/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Component from '@glimmer/component';
import { inject as service } from '@ember/service';
import { tracked } from '@glimmer/tracking';
import { action } from '@ember/object';
import { task } from 'ember-concurrency';
import { waitFor } from '@ember/test-waiters';
import { getRules } from '../../../utils/generated-role-rules';
import errorMessage from 'vault/utils/error-message';

/**
 * @module CreateAndEditRolePage
 * CreateAndEditRolePage component is a child component for create and edit role pages.
 *
 * @param {object} model - role model that contains role record and backend
 */

export default class CreateAndEditRolePageComponent extends Component {
  @service 'host-router';
  @service flashMessages;
  @service intl;

  @tracked roleRulesTemplates;
  @tracked selectedTemplateId;
  @tracked modelValidations;
  @tracked invalidFormAlert;
  @tracked errorBanner;

  constructor() {
    super(...arguments);
    // generated role rules are only rendered for the full object chain option
    if (this.args.model.generationPreference === 'full') {
      this.initRoleRules();
    }
    // if editing and annotations or labels exist expand the section
    const { extraAnnotations, extraLabels } = this.args.model;
    if (extraAnnotations || extraLabels) {
      this.showAnnotations = true;
    }
  }

  get generationPreferences() {
    const intl = this.intl;
    return [
      {
        title: intl.t('engines.kubernetesUi.generationPreferences.basicTitle'),
        description: intl.t('engines.kubernetesUi.generationPreferences.basicDescription'),
        value: 'basic',
      },
      {
        title: intl.t('engines.kubernetesUi.generationPreferences.expandedTitle'),
        description: intl.t('engines.kubernetesUi.generationPreferences.expandedDescription'),
        value: 'expanded',
      },
      {
        title: intl.t('engines.kubernetesUi.generationPreferences.fullTitle'),
        description: intl.t('engines.kubernetesUi.generationPreferences.fullDescription'),
        value: 'full',
      },
    ];
  }

  get extraFields() {
    return [
      {
        type: 'annotations',
        key: 'extraAnnotations',
        titleKey: 'engines.kubernetesUi.extraAnnotations',
        descriptionKey: 'engines.kubernetesUi.annotationsDescription',
      },
      {
        type: 'labels',
        key: 'extraLabels',
        titleKey: 'engines.kubernetesUi.extraLabels',
        descriptionKey: 'engines.kubernetesUi.labelsDescription',
      },
    ];
  }

  get roleRulesHelpText() {
    const message = this.intl.t('engines.kubernetesUi.roleRulesHelp');
    const link = `<a href="https://kubernetes.io/docs/reference/access-authn-authz/rbac/" target="_blank" rel="noopener noreferrer">${this.intl.t(
      'engines.kubernetesUi.roleRulesHelpLink'
    )}</a>`;
    return `${message} ${link}.`;
  }

  localizedRulesTemplates() {
    return getRules().map((template) => ({ ...template, label: this.intl.t(template.labelKey) }));
  }

  @action
  initRoleRules() {
    // first check if generatedRoleRules matches one of the templates, the user may have chosen a template and not made changes
    // in this case we need to select the corresponding template in the dropdown
    // if there is no match then replace the example rules with the user defined value for no template option
    const { generatedRoleRules } = this.args.model;
    const rulesTemplates = this.localizedRulesTemplates();
    this.selectedTemplateId = '1';

    if (generatedRoleRules) {
      const template = rulesTemplates.find((x) => x.rules === generatedRoleRules);
      if (template) {
        this.selectedTemplateId = template.id;
      } else {
        rulesTemplates.find((x) => x.id === '1').rules = generatedRoleRules;
      }
    }
    this.roleRulesTemplates = rulesTemplates;
  }

  @action
  resetRoleRules() {
    this.roleRulesTemplates = this.localizedRulesTemplates();
  }

  @action
  selectTemplate(event) {
    this.selectedTemplateId = event.target.value;
  }

  @action
  changePreference(pref) {
    if (pref === 'full') {
      this.initRoleRules();
    } else {
      this.selectedTemplateId = null;
    }
    this.args.model.generationPreference = pref;
  }

  @task
  @waitFor
  *save() {
    try {
      // set generatedRoleRoles to value of selected template
      const selectedTemplate = this.roleRulesTemplates?.find((x) => x.id === this.selectedTemplateId);
      if (selectedTemplate) {
        this.args.model.generatedRoleRules = selectedTemplate.rules;
      }
      yield this.args.model.save();
      this['host-router'].transitionTo(
        'vault.cluster.secrets.backend.kubernetes.roles.role.details',
        this.args.model.name
      );
    } catch (error) {
      const message = errorMessage(error, this.intl.t('engines.kubernetesUi.saveRoleError'));
      this.errorBanner = message;
      this.invalidFormAlert = this.intl.t('engines.kubernetesUi.invalidForm');
    }
  }

  @action
  async onSave(event) {
    event.preventDefault();
    const { isValid, state, invalidFormMessage } = await this.args.model.validate();
    if (isValid) {
      this.modelValidations = null;
      this.save.perform();
    } else {
      this.invalidFormAlert = invalidFormMessage;
      this.modelValidations = state;
    }
  }

  @action
  cancel() {
    const { model } = this.args;
    const method = model.isNew ? 'unloadRecord' : 'rollbackAttributes';
    model[method]();
    this['host-router'].transitionTo('vault.cluster.secrets.backend.kubernetes.roles');
  }
}
