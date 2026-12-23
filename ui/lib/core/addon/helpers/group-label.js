import Helper from '@ember/component/helper';
import { inject as service } from '@ember/service';

// English group names stay the identifiers used by models and templates;
// only the displayed label is translated.
const GROUP_KEYS = {
  'Method Options': 'engines.secretEngine.methodOptions',
  'More options': 'common.moreOptions',
  Options: 'common.group.options',
  'RADIUS Options': 'access.authConfig.radiusOptions',
  'Azure Options': 'access.authConfig.azureOptions',
  'LDAP Options': 'access.authConfig.ldapOptions',
  'Customize User Search': 'access.authConfig.customizeUserSearch',
  'Customize Group Membership Search': 'access.authConfig.customizeGroupMembershipSearch',
  'AWS Options': 'access.authConfig.awsOptions',
  'Kubernetes Options': 'access.authConfig.kubernetesOptions',
};

export default class GroupLabelHelper extends Helper {
  @service intl;

  compute([group]) {
    if (!group) return group;
    const key = GROUP_KEYS[group];
    if (key) return this.intl.t(key);
    const typeOptions = /^(OIDC|JWT) Options$/.exec(group);
    if (typeOptions) return this.intl.t('access.authConfig.jwtOptions', { type: typeOptions[1] });
    return group;
  }
}
