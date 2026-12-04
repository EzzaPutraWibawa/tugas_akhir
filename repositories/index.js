const { client, getConnectionInfo } = require('../shared/db/client');
const { initDatabase } = require('../shared/db/schema');
const { DEFAULT_DEFENSE_POLICY } = require('../types/models');
const { parseDefensePolicy } = require('../utils/policyParser');

const serversRepo = require('./serversRepo');
const metricsRepo = require('./metricsRepo');
const incidentsRepo = require('./incidentsRepo');
const settingsRepo = require('./settingsRepo');
const ddosRepo = require('./ddosRepo');
const attackerRepo = require('./attackerRepo');
const commandRepo = require('./commandRepo');
const authRepo = require('./authRepo');
const cloudGuardRepo = require('./cloudGuardRepo');

const DB = {
  DEFAULT_DEFENSE_POLICY,
  parseDefensePolicy,
  getConnectionInfo,
  getClient() {
    return client;
  },
  init() {
    return initDatabase();
  },
  ...serversRepo,
  ...metricsRepo,
  ...incidentsRepo,
  ...settingsRepo,
  ...ddosRepo,
  ...attackerRepo,
  ...commandRepo,
  ...authRepo,
  ...cloudGuardRepo
};

module.exports = DB;
