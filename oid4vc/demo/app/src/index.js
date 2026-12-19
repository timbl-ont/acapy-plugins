import express from "express";

import axios from "axios";

import { v4 as uuidv4 } from "uuid";
import {default as NodeCache } from "node-cache";
import QRCode from "qrcode-svg";

import path from "node:path";

import { logger, API_BASE_URL, API_KEY, iaca_certificate_pem } from "./config.js";
import { initialize } from "./init.js";

import { fileURLToPath } from 'url';
import { dirname } from 'path';
import { EventEmitter } from 'node:events';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);


// ######## ##     ## ########  ########  ########  ######   ######
// ##        ##   ##  ##     ## ##     ## ##       ##    ## ##    ##
// ##         ## ##   ##     ## ##     ## ##       ##       ##
// ######      ###    ########  ########  ######    ######   ######
// ##         ## ##   ##        ##   ##   ##             ##       ##
// ##        ##   ##  ##        ##    ##  ##       ##    ## ##    ##
// ######## ##     ## ##        ##     ## ########  ######   ######
// Setup the Express app

const app = express();
app.locals.authServer = (process.env.AUTH_SERVER || "reference").toLowerCase();
app.set("views", path.join(__dirname, "templates"));
app.set('view engine', 'ejs');
app.use(express.urlencoded({extended: false}));
app.use(express.json());
app.use(express.static("public"));

const events = new EventEmitter();
const exchangeCache = new NodeCache({ stdTTL: 300, checkperiod: 400 });
const presentationCache = new NodeCache({ stdTTL: 300, checkperiod: 400 });

const {
  token,
  issuerDID,
  sdJwtMultikey,
  mdocMultikey,
  sdJwtIssuerId,
  jwtVcSupportedCredID,
  jwtStatusListID,
  mdocSupportedCredID,
  sdJwtVariants,
} = await initialize();

function rejectUnconfigured(req, res, label) {
  const message = `${label} is not available. Check the demo-app startup logs.`;
  events.emit(`issuance-${req.body.registrationId}`, {type: "message", message});
  res.status(503).send(message);
}

const escapeHtml = (text) =>
  String(text).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");


//    ###     ######     ###            ########  ##    ##
//   ## ##   ##    ##   ## ##           ##     ##  ##  ##
//  ##   ##  ##        ##   ##          ##     ##   ####
// ##     ## ##       ##     ## ####### ########     ##
// ######### ##       #########         ##           ##
// ##     ## ##    ## ##     ##         ##           ##
// ##     ##  ######  ##     ##         ##           ##
// ACA-Py related controller helper functions

// Begin Issue JWT Credential Flow
async function issue_jwt_credential(req, res) {
  if (!jwtVcSupportedCredID) {
    return rejectUnconfigured(req, res, "JWT VC");
  }
  res.status(200).send("");
  events.emit(`issuance-${req.body.registrationId}`, {type: "message", message: "Received credential data from user."});

  const { fname: firstName, lname: lastName, email } = req.body

  const headers = {
    accept: "application/json",
  };
  axios.defaults.withCredentials = true;
  axios.defaults.headers.common["Access-Control-Allow-Origin"] = API_BASE_URL;
  axios.defaults.headers.common["X-API-KEY"] = API_KEY;
  axios.defaults.headers.common["Authorization"] = "Bearer " + token.token;

  // Create Credential Exchange records
  const exchangeCreateUrl = `${API_BASE_URL}/oid4vci/exchange/create`;
  const exchangeCreateOptions = {
    credential_subject: { id: req.body.registrationId, first_name: firstName, last_name: lastName, email },
    did: issuerDID,
    verification_method: issuerDID+"#0",
    supported_cred_id: jwtVcSupportedCredID,
  };
  events.emit(`issuance-${req.body.registrationId}`, {type: "message", message: "Generating Credential Exchange."});
  events.emit(`issuance-${req.body.registrationId}`, {type: "message", message: `Posting Credential Exchange Creation Request to: ${exchangeCreateUrl}`});
  events.emit(`issuance-${req.body.registrationId}`, {type: "debug-message", message: "Request options", data: exchangeCreateOptions});
  const exchangeResponse = await axios.post(exchangeCreateUrl, exchangeCreateOptions);
  const exchangeId = exchangeResponse.data.exchange_id;
  events.emit(`issuance-${req.body.registrationId}`, {type: "message", message: `Received Credential Exchange ID: ${exchangeId}`});


  // Get Credential Offer information
  const credentialOfferUrl = `${API_BASE_URL}/oid4vci/credential-offer`;
  const queryParams = {
    user_pin_required: false,
    exchange_id: exchangeId,
  };
  const credentialOfferOptions = {
    params: queryParams,
    headers: headers,
  };
  events.emit(`issuance-${req.body.registrationId}`, {type: "message", message: "Requesting Credential Offer."});
  events.emit(`issuance-${req.body.registrationId}`, {type: "message", message: `Retrieving Credential Offer from: ${credentialOfferUrl}`});
  events.emit(`issuance-${req.body.registrationId}`, {type: "debug-message", message: "Request options", data: credentialOfferOptions});
  const offerResponse = await axios.get(credentialOfferUrl, credentialOfferOptions);
  const credentialOffer = offerResponse.data;

  // Generate QRCode and send it to the browser via HTMX events
  logger.info(JSON.stringify(offerResponse.data));
  logger.info(exchangeId);
  
  let qrcode;
  if (credentialOffer.hasOwnProperty("credential_offer")) {
    // credential offer is passed by value
    qrcode = credentialOffer.credential_offer
  } else {
    // credential offer is passed by reference, and the wallet must dereference it using the
    // /oid4vci/dereference-credential-offer endpoint
    qrcode = credentialOffer.credential_offer_uri
  }

  events.emit(`issuance-${req.body.registrationId}`, {type: "message", message: `Sending offer to user: ${qrcode}`});
  events.emit(`issuance-${req.body.registrationId}`, {type: "qrcode", credentialOffer, exchangeId, qrcode});
  exchangeCache.set(exchangeId, { exchangeId, credentialOffer, did: issuerDID, jwtVcSupportedCredID, registrationId: req.body.registrationId });

  // Polling for the credential is an option at this stage, but we opt to just listen for the appropriate webhook instead
  events.emit(`issuance-${req.body.registrationId}`, {type: "message", message: "Begin listening for credential to be issued."});
}


// Begin Issue SD-JWT Credential Flow
async function issue_sdjwt_credential(req, res) {
  const variant = sdJwtVariants[req.body["credential-type"]];
  const useMultikey = variant.signer === "multikey";
  if (!variant.supportedCredID) {
    return rejectUnconfigured(req, res, variant.label);
  }
  res.status(200).send("");
  events.emit(`issuance-${req.body.registrationId}`, {type: "message", message: "Received credential data from user."});

  const { fname: firstName, lname: lastName, age: ageString } = req.body
  const age = parseInt(ageString);

  const headers = {
    accept: "application/json",
  };
  axios.defaults.withCredentials = true;
  axios.defaults.headers.common["Access-Control-Allow-Origin"] = API_BASE_URL;
  axios.defaults.headers.common["X-API-KEY"] = API_KEY;
  axios.defaults.headers.common["Authorization"] = "Bearer " + token.token;

  const exchangeSigner = useMultikey
    ? { issuer_id: sdJwtIssuerId, signing_multikey: sdJwtMultikey }
    : { did: issuerDID, verification_method: issuerDID + "#0" };

  const isRefresh = req.body['is-refresh'] === 'on';
  const refreshId = (req.body['refresh-id'] || "").trim();

  const exchangeCreateOptions = {
    ...exchangeSigner,
    supported_cred_id: variant.supportedCredID,
    credential_subject: {
      given_name: firstName,
      family_name: lastName,
      something_nested: {key1: {key2: {key3: "something nested"}}},
      source_document_type: "id_card",
      age_is_over_12: true,
      age_is_over_14: true,
      age_is_over_16: true,
      age_is_over_18: true,
      age_is_over_21: true,
      age_is_over_65: false,
    },
  };
  
  let exchangeId;
  if (isRefresh) {
    if (!refreshId) {
      events.emit(`issuance-${req.body.registrationId}`, {type: "message", message: "<b>Credential refresh failed:</b> enter the Refresh ID of the credential to refresh."});
      return;
    }
    const refreshUrl = `${API_BASE_URL}/oid4vci/credential-refresh/${encodeURIComponent(refreshId)}`;
    events.emit(`issuance-${req.body.registrationId}`, {type: "message", message: `Posting Credential Refresh Request to: ${refreshUrl}`});
    events.emit(`issuance-${req.body.registrationId}`, {type: "debug-message", message: "Request options", data: exchangeCreateOptions});
    let exchangeResponse;
    try {
      exchangeResponse = await axios.patch(refreshUrl, exchangeCreateOptions);
    } catch (err) {
      const status = err.response?.status ?? "no response";
      const detail = err.response?.data ? JSON.stringify(err.response.data) : err.message;
      logger.error(`Credential refresh for ${refreshId} failed: ${status} ${detail}`);
      events.emit(`issuance-${req.body.registrationId}`, {type: "message", message: `<b>Credential refresh failed</b> (${status}): ${escapeHtml(detail)}`});
      return;
    }
    exchangeId = exchangeResponse.data.exchange_id;
  } else {
    const exchangeCreateUrl = `${API_BASE_URL}/oid4vci/exchange/create`;
    events.emit(`issuance-${req.body.registrationId}`, {type: "message", message: "Generating Credential Exchange."});
    events.emit(`issuance-${req.body.registrationId}`, {type: "message", message: `Posting Credential Exchange Creation Request to: ${exchangeCreateUrl}`});
    events.emit(`issuance-${req.body.registrationId}`, {type: "debug-message", message: "Request options", data: exchangeCreateOptions});
    const exchangeResponse = await axios.post(exchangeCreateUrl, exchangeCreateOptions);
    exchangeId = exchangeResponse.data.exchange_id;
    variant.lastRefreshId = exchangeResponse.data.refresh_id || variant.lastRefreshId;
  }
  events.emit(`issuance-${req.body.registrationId}`, {type: "message", message: `Received Credential Exchange ID: ${exchangeId}`});


  if (!isRefresh) {
    // Get Credential Offer information
    const credentialOfferUrl = `${API_BASE_URL}/oid4vci/credential-offer`;
    const queryParams = {
      user_pin_required: false,
      exchange_id: exchangeId,
    };
    const credentialOfferOptions = {
      params: queryParams,
      headers: headers,
    };
    events.emit(`issuance-${req.body.registrationId}`, {type: "message", message: "Requesting Credential Offer."});
    events.emit(`issuance-${req.body.registrationId}`, {type: "message", message: `Retrieving Credential Offer from: ${credentialOfferUrl}`});
    events.emit(`issuance-${req.body.registrationId}`, {type: "debug-message", message: "Request options", data: credentialOfferOptions});
    const offerResponse = await axios.get(credentialOfferUrl, credentialOfferOptions);
    const credentialOffer = offerResponse.data;

    // Generate QRCode and send it to the browser via HTMX events
    logger.info(JSON.stringify(offerResponse.data));
    logger.info(exchangeId);

    let qrcode;
    if (credentialOffer.hasOwnProperty("credential_offer")) {
      // credential offer is passed by value
      qrcode = credentialOffer.credential_offer
    } else {
      // credential offer is passed by reference, and the wallet must dereference it using the
      // /oid4vci/dereference-credential-offer endpoint
      qrcode = credentialOffer.credential_offer_uri
    }

    events.emit(`issuance-${req.body.registrationId}`, {type: "message", message: `Sending offer to user: ${qrcode}`});
    events.emit(`issuance-${req.body.registrationId}`, {type: "qrcode", credentialOffer, exchangeId, qrcode});
    exchangeCache.set(exchangeId, { exchangeId, credentialOffer, sdJwtSupportedCredID: variant.supportedCredID, registrationId: req.body.registrationId });

    // Polling for the credential is an option at this stage, but we opt to just listen for the appropriate webhook instead
    events.emit(`issuance-${req.body.registrationId}`, {type: "message", message: "Begin listening for credential to be issued."});
  } else {
    events.emit(`issuance-${req.body.registrationId}`, {type: "message", message: `Credential refresh prepared for Refresh ID ${escapeHtml(refreshId)}. Refresh the credential in the wallet to receive it.`});
  }
}

// Begin Issue mDL (mso_mdoc) Credential Flow
async function issue_mdoc_credential(req, res) {
  if (!mdocSupportedCredID) {
    return rejectUnconfigured(req, res, "mDL");
  }
  res.status(200).send("");
  events.emit(`issuance-${req.body.registrationId}`, {type: "message", message: "Received mDL credential data from user."});

  console.log("req.body", req.body);
  const {
    family_name,
    given_name,
    birth_date,
    birth_place,
    sex,
    issue_date,
    expiry_date,
    issuing_authority,
    document_number,
    issuing_country,
    un_distinguishing_sign,
    portrait,
    resident_address,
    resident_city,
    resident_state,
    resident_postal_code,
    resident_country,
  } = req.body;

  const sexInt = parseInt(sex, 10);
  // age_over_NN: true from the NNth birthday on (calendar date, UTC).
  const birth = new Date(birth_date);
  const ageOver = (years) =>
    Date.now() >=
    Date.UTC(birth.getUTCFullYear() + years, birth.getUTCMonth(), birth.getUTCDate());
  const age_over_18 = ageOver(18);
  const age_over_19 = ageOver(19);
  const age_over_21 = ageOver(21);
  const age_over_65 = ageOver(65);

  const headers = {
    accept: "application/json",
  };

  axios.defaults.withCredentials = true;
  axios.defaults.headers.common["Access-Control-Allow-Origin"] = API_BASE_URL;
  axios.defaults.headers.common["X-API-KEY"] = API_KEY;
  axios.defaults.headers.common["Authorization"] = "Bearer " + token.token;

  // Create credential exchange
  const exchangeCreateUrl = `${API_BASE_URL}/oid4vci/exchange/create`;
 
  console.log("FAMILY NAME", family_name);
  const exchangeCreateOptions = {
      supported_cred_id: mdocSupportedCredID,
      credential_subject: {
        "org.iso.18013.5.1": {
          family_name,
          given_name,
          birth_date,
          issue_date,
          expiry_date,
          issuing_country,
          issuing_authority,
          document_number,
          portrait,
          un_distinguishing_sign,
          age_over_18,
          age_over_19,
          age_over_21,
          age_over_65,
          birth_place,
          sex: sexInt,
          resident_address,
          resident_city,
          resident_state,
          resident_postal_code,
          resident_country,
        }
      },
      signing_multikey: mdocMultikey,
  };

  events.emit(`issuance-${req.body.registrationId}`, {type: "message", message: "Generating Credential Exchange."});
  events.emit(`issuance-${req.body.registrationId}`, {type: "message", message: `Posting Credential Exchange Creation Request to: ${exchangeCreateUrl}`});
  events.emit(`issuance-${req.body.registrationId}`, {type: "debug-message", message: "Request options", data: exchangeCreateOptions});
  
  const exchangeResponse = await axios.post(exchangeCreateUrl, exchangeCreateOptions);
  const exchangeId = exchangeResponse.data.exchange_id;
  events.emit(`issuance-${req.body.registrationId}`, {type: "message", message: `Received Credential Exchange ID: ${exchangeId}`});
  
  
  // Get credential offer and emit QR code as in other flows
  const credentialOfferUrl = `${API_BASE_URL}/oid4vci/credential-offer`;
  const queryParams = {
    exchange_id: exchangeId,
    user_pin_required: false,
  };

  const credentialOfferOptions = {
    params: queryParams,
    headers: headers,
  };
  events.emit(`issuance-${req.body.registrationId}`, {type: "message", message: "Requesting Credential Offer."});
  events.emit(`issuance-${req.body.registrationId}`, {type: "message", message: `Retrieving Credential Offer from: ${credentialOfferUrl}`});
  events.emit(`issuance-${req.body.registrationId}`, {type: "debug-message", message: "Request options", data: credentialOfferOptions});
  const offerResponse = await axios.get(credentialOfferUrl, credentialOfferOptions);
  const credentialOffer = offerResponse.data;
  
  let qrcode;
  if (credentialOffer.credential_offer) {
    qrcode = credentialOffer.credential_offer;
  } else {
    qrcode = credentialOffer.credential_offer_uri;
  } 
  logger.info(JSON.stringify(offerResponse.data));
  logger.info(exchangeId);
  events.emit(`issuance-${req.body.registrationId}`, {type: "message", message: `Sending offer to user: ${qrcode}`});
  events.emit(`issuance-${req.body.registrationId}`, {type: "qrcode", credentialOffer, exchangeId, qrcode});
  exchangeCache.set(exchangeId, { exchangeId, credentialOffer, mdocSupportedCredID, registrationId: req.body.registrationId });

  events.emit(`issuance-${req.body.registrationId}`, {type: "message", message: "Begin listening for credential to be issued."});
}

// Begin JWT VC JSON Presentation Flow
async function create_jwt_vc_presentation(req, res) {
  const presentationId = req.params.id;
  const commonHeaders = {
    accept: "application/json",
    "Content-Type": "application/json",
    "Authorization": "Bearer " + token.token,
  };
  if (API_KEY) {
    commonHeaders["X-API-KEY"] =  API_KEY;
  }
  axios.defaults.withCredentials = true;
  axios.defaults.headers.common["Access-Control-Allow-Origin"] = API_BASE_URL;
  axios.defaults.headers.common["X-API-KEY"] = API_KEY;
  axios.defaults.headers.common["Authorization"] = "Bearer " + token.token;


  const fetchApiData = async (url, options) => {
    const response = await fetch(url, options);
    return await response.json();
  };


  // Create Presentation Definition
  events.emit(`presentation-${presentationId}`, {type: "message", message: "Creating Presentation Definition."});
  const presentationDefinition = {"pres_def": {
    "id": uuidv4(),
    "purpose": "Present basic profile info",
    "format": {
      "jwt_vc_json": {
        "alg": [
          "ES256"
        ]
      },
      "jwt_vp_json": {
        "alg": [
          "ES256"
        ]
      },
      "jwt_vc": {
        "alg": [
          "ES256"
        ]
      },
      "jwt_vp": {
        "alg": [
          "ES256"
        ]
      }
    },
    "input_descriptors": [
      {
        "id": "4ce7aff1-0234-4f35-9d21-251668a60950",
        "name": "Profile",
        "purpose": "Present basic profile info",
        "constraints": {
          "fields": [
            {
              "name": "name",
              "path": [
                "$.vc.credentialSubject.first_name",
                "$.credentialSubject.first_name"
              ],
              "filter": {
                "type": "string",
                "pattern": "^.{1,64}$"
              }
            },
            {
              "name": "lastname",
              "path": [
                "$.vc.credentialSubject.last_name",
                "$.credentialSubject.last_name"
              ],
              "filter": {
                "type": "string",
                "pattern": "^.{1,64}$"
              }
            }
          ]
        }
      }
    ]
  }
  };

  const presentationDefinitionUrl = `${API_BASE_URL}/oid4vp/presentation-definition`;
  const presentationDefinitionOptions = {
    method: "POST",
    headers: commonHeaders,
    body: JSON.stringify(presentationDefinition),
  };
  logger.warn(presentationDefinitionUrl);
  events.emit(`presentation-${presentationId}`, {type: "message", message: `Posting Presentation Definition to: ${presentationDefinitionUrl}`});
  events.emit(`presentation-${presentationId}`, {type: "debug-message", message: "Request options", data: presentationDefinitionOptions});
  const presentationDefinitionData = await fetchApiData(
    presentationDefinitionUrl,
    presentationDefinitionOptions
  );
  logger.info("Created presentation?");
  logger.trace(JSON.stringify(presentationDefinitionData));
  logger.trace(presentationDefinitionData.pres_def_id);
  events.emit(`presentation-${presentationId}`, {type: "message", message: `Created Presentation Definition`});
  events.emit(`presentation-${presentationId}`, {type: "message", message: `Presentation Definition ID: ${presentationDefinitionData.pres_def_id}`});
  events.emit(`presentation-${presentationId}`, {type: "debug-message", message: "Response data", data: presentationDefinitionData});


  // Create Presentation Request
  const presentationRequestUrl = `${API_BASE_URL}/oid4vp/request`;
  const presentationRequestOptions = {
    method: "POST",
    headers: commonHeaders,
    body: JSON.stringify({
      "pres_def_id": presentationDefinitionData.pres_def_id,
      "vp_formats": {
        "jwt_vc": { "alg": [ "ES256", "EdDSA" ] },
        "jwt_vp": { "alg": [ "ES256", "EdDSA" ] },
        "jwt_vc_json": { "alg": [ "ES256", "EdDSA" ] },
        "jwt_vp_json": { "alg": [ "ES256", "EdDSA" ] }
      },
    }),
  };
  events.emit(`presentation-${presentationId}`, {type: "message", message: `Generating Presentation Request.`});
  events.emit(`presentation-${presentationId}`, {type: "message", message: `Posting Presentation Request to: ${presentationRequestUrl}`});
  events.emit(`presentation-${presentationId}`, {type: "debug-message", message: "Request options", data: presentationRequestOptions});
  const presentationRequestData = await fetchApiData(
    presentationRequestUrl,
    presentationRequestOptions
  );
  events.emit(`presentation-${presentationId}`, {type: "message", message: `Generated Presentation Request.`});
  events.emit(`presentation-${presentationId}`, {type: "message", message: `Presentation Request URI: ${presentationRequestData?.request_uri}`});
  events.emit(`presentation-${presentationId}`, {type: "debug-message", message: "Response data", data: presentationRequestData});

  // Grab the relevant data and store it for later reference while waiting for the webhooks from ACA-Py
  let code = presentationRequestData.request_uri;
  presentationCache.set(presentationDefinitionData.pres_def_id, { presentationDefinitionData, presentationRequestData, presentationId: presentationId });
  logger.trace(JSON.stringify(presentationRequestData, null, 2));

  // Generate a QRCode and return it to the browser (HTMX replaces a div with our current response)
  var qrcode = new QRCode({
    content: code,
    padding: 4,
    width: 256,
    height: 256,
    color: "#000000",
    background: "#ffffff",
    ecl: "M",
  });
  qrcode = qrcode.svg()
  qrcode = qrcode.substring(qrcode.indexOf('?>')+2,qrcode.length)
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.send(qrcode);

  // Polling for the credential is an option at this stage, but we opt to just listen for the appropriate webhook instead
}

// Begin SD-JWT Presentation Flow
async function create_sd_jwt_presentation(req, res) {
  const presentationId = req.params.id;
  const commonHeaders = {
    accept: "application/json",
    "Content-Type": "application/json",
    "Authorization": "Bearer " + token.token,
  };
  if (API_KEY) {
    commonHeaders["X-API-KEY"] =  API_KEY;
  }
  axios.defaults.withCredentials = true;
  axios.defaults.headers.common["Access-Control-Allow-Origin"] = API_BASE_URL;
  axios.defaults.headers.common["X-API-KEY"] = API_KEY;
  axios.defaults.headers.common["Authorization"] = "Bearer " + token.token;


  const fetchApiData = async (url, options) => {
    const response = await fetch(url, options);
    return await response.json();
  };


  // Create DCQL Query for the SD-JWT ID Card
  events.emit(`presentation-${presentationId}`, {type: "message", message: "Creating DCQL Query for SD-JWT ID Card."});
  const dcqlQueryUrl = `${API_BASE_URL}/oid4vp/dcql/queries`;
  const dcqlQueryOptions = {
    method: "POST",
    headers: commonHeaders,
    body: JSON.stringify({
      credentials: [
        {
          id: "IDCard",
          format: "dc+sd-jwt",
          meta: {
            vct_values: ["ExampleIDCard"]
          },
          claims: [
            { path: ["family_name"] },
            { path: ["given_name"] },
            { path: ["something_nested", "key1", "key2", "key3"] },
          ],
        }
      ]
    }),
  };
  events.emit(`presentation-${presentationId}`, {type: "message", message: `Posting DCQL Query to: ${dcqlQueryUrl}`});
  events.emit(`presentation-${presentationId}`, {type: "debug-message", message: "Request options", data: dcqlQueryOptions});
  const dcqlQueryData = await fetchApiData(dcqlQueryUrl, dcqlQueryOptions);
  const dcqlQueryId = dcqlQueryData.dcql_query_id;
  events.emit(`presentation-${presentationId}`, {type: "message", message: `Created DCQL Query ID: ${dcqlQueryId}`});
  events.emit(`presentation-${presentationId}`, {type: "debug-message", message: "Response data", data: dcqlQueryData});


  // Create Presentation Request using the DCQL query
  const presentationRequestUrl = `${API_BASE_URL}/oid4vp/request`;
  const presentationRequestOptions = {
    method: "POST",
    headers: commonHeaders,
    body: JSON.stringify({
      "dcql_query_id": dcqlQueryId,
      "vp_formats": {
        "dc+sd-jwt": {
            "sd-jwt_alg_values": [
                "ES256",
                "ES384"
            ],
            "kb-jwt_alg_values": [
                "ES256",
                "ES384"
            ]
        }
      },
    }),
  };
  events.emit(`presentation-${presentationId}`, {type: "message", message: `Generating Presentation Request.`});
  events.emit(`presentation-${presentationId}`, {type: "message", message: `Posting Presentation Request to: ${presentationRequestUrl}`});
  events.emit(`presentation-${presentationId}`, {type: "debug-message", message: "Request options", data: presentationRequestOptions});
  const presentationRequestData = await fetchApiData(
    presentationRequestUrl,
    presentationRequestOptions
  );
  events.emit(`presentation-${presentationId}`, {type: "message", message: `Generated Presentation Request.`});
  events.emit(`presentation-${presentationId}`, {type: "message", message: `Presentation Request URI: ${presentationRequestData?.request_uri}`});
  events.emit(`presentation-${presentationId}`, {type: "debug-message", message: "Response data", data: presentationRequestData});

  // Grab the relevant data and store it for later reference while waiting for the webhooks from ACA-Py
  let code = presentationRequestData.request_uri;
  presentationCache.set(dcqlQueryId, { dcqlQueryData, presentationRequestData, presentationId: presentationId });
  logger.trace(JSON.stringify(presentationRequestData, null, 2));

  // Generate a QRCode and return it to the browser (HTMX replaces a div with our current response)
  var qrcode = new QRCode({
    content: code,
    padding: 4,
    width: 256,
    height: 256,
    color: "#000000",
    background: "#ffffff",
    ecl: "M",
  });
  qrcode = qrcode.svg()
  qrcode = qrcode.substring(qrcode.indexOf('?>')+2,qrcode.length)
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.send(qrcode);

  // Polling for the credential is an option at this stage, but we opt to just listen for the appropriate webhook instead
}

// Begin mDOC Presentation Flow (DCQL)
async function create_mdoc_presentation(req, res) {
  const presentationId = req.params.id;
  const commonHeaders = {
    accept: "application/json",
    "Content-Type": "application/json",
    "Authorization": "Bearer " + token.token,
  };
  if (API_KEY) {
    commonHeaders["X-API-KEY"] =  API_KEY;
  }
  axios.defaults.withCredentials = true;
  axios.defaults.headers.common["Access-Control-Allow-Origin"] = API_BASE_URL;
  axios.defaults.headers.common["X-API-KEY"] = API_KEY;
  axios.defaults.headers.common["Authorization"] = "Bearer " + token.token;

  const fetchApiData = async (url, options) => {
    const response = await fetch(url, options);
    return await response.json();
  };

  // Create DCQL Query for mDL
  events.emit(`presentation-${presentationId}`, {type: "message", message: "Creating DCQL Query for mDL."});
  const dcqlQueryUrl = `${API_BASE_URL}/oid4vp/dcql/queries`;
  const dcqlQueryOptions = {
    method: "POST",
    headers: commonHeaders,
    body: JSON.stringify({
      credentials: [
        {
          id: "mDL",
          format: "mso_mdoc",
          meta: {
            doctype_value: "org.iso.18013.5.1.mDL"
          },
          claims: [
            { path: ["org.iso.18013.5.1", "family_name"] },
            { path: ["org.iso.18013.5.1", "given_name"] },
            { path: ["org.iso.18013.5.1", "document_number"] },
            { path: ["org.iso.18013.5.1", "issuing_country"] },
            { path: ["org.iso.18013.5.1", "expiry_date"] },
          ],
        }
      ]
    }),
  };
  events.emit(`presentation-${presentationId}`, {type: "message", message: `Posting DCQL Query to: ${dcqlQueryUrl}`});
  events.emit(`presentation-${presentationId}`, {type: "debug-message", message: "Request options", data: dcqlQueryOptions});
  const dcqlQueryData = await fetchApiData(dcqlQueryUrl, dcqlQueryOptions);
  const dcqlQueryId = dcqlQueryData.dcql_query_id;
  events.emit(`presentation-${presentationId}`, {type: "message", message: `Created DCQL Query ID: ${dcqlQueryId}`});
  events.emit(`presentation-${presentationId}`, {type: "debug-message", message: "Response data", data: dcqlQueryData});

  // Create Presentation Request using the DCQL query
  const presentationRequestUrl = `${API_BASE_URL}/oid4vp/request`;
  const presentationRequestOptions = {
    method: "POST",
    headers: commonHeaders,
    body: JSON.stringify({
      dcql_query_id: dcqlQueryId,
      vp_formats: {
        mso_mdoc: {
          alg: ["ES256"]
        }
      },
    }),
  };
  events.emit(`presentation-${presentationId}`, {type: "message", message: `Generating Presentation Request.`});
  events.emit(`presentation-${presentationId}`, {type: "message", message: `Posting Presentation Request to: ${presentationRequestUrl}`});
  events.emit(`presentation-${presentationId}`, {type: "debug-message", message: "Request options", data: presentationRequestOptions});
  const presentationRequestData = await fetchApiData(
    presentationRequestUrl,
    presentationRequestOptions
  );
  events.emit(`presentation-${presentationId}`, {type: "message", message: `Generated Presentation Request.`});
  events.emit(`presentation-${presentationId}`, {type: "message", message: `Presentation Request URI: ${presentationRequestData?.request_uri}`});
  events.emit(`presentation-${presentationId}`, {type: "debug-message", message: "Response data", data: presentationRequestData});

  // Grab the relevant data and store it for later reference while waiting for the webhooks from ACA-Py
  let code = presentationRequestData.request_uri;
  presentationCache.set(dcqlQueryId, { dcqlQueryData, presentationRequestData, presentationId: presentationId });
  logger.trace(JSON.stringify(presentationRequestData, null, 2));

  // Generate a QRCode and return it to the browser (HTMX replaces a div with our current response)
  var qrcode = new QRCode({
    content: code,
    padding: 4,
    width: 256,
    height: 256,
    color: "#000000",
    background: "#ffffff",
    ecl: "M",
  });
  qrcode = qrcode.svg()
  qrcode = qrcode.substring(qrcode.indexOf('?>')+2,qrcode.length)
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.send(qrcode);
}

// ##     ## ######## ##     ## ##     ##
// ##     ##    ##    ###   ###  ##   ##
// ##     ##    ##    #### ####   ## ##
// #########    ##    ## ### ##    ###
// ##     ##    ##    ##     ##   ## ##
// ##     ##    ##    ##     ##  ##   ##
// ##     ##    ##    ##     ## ##     ##
// ######## ##     ## ######## ##    ## ########  ######
// ##       ##     ## ##       ###   ##    ##    ##    ##
// ##       ##     ## ##       ####  ##    ##    ##
// ######   ##     ## ######   ## ## ##    ##     ######
// ##        ##   ##  ##       ##  ####    ##          ##
// ##         ## ##   ##       ##   ###    ##    ##    ##
// ########    ###    ######## ##    ##    ##     ######

function handleEvents(event_type, req, res) {
  // Send headers indicating that this is an HTMX stream
  res.writeHead(200, {
    "Connection": "keep-alive",
    "Cache-Control": "no-cache",
    "Content-Type": "text/event-stream",
  });

  // Reset data
  logger.trace("HTMX Stream started!");
  res.write(`event: debug\ndata: \n\n`);
  res.write(`event: qrcode\ndata: \n\n`);
  let state = ""

  // When we receive an event
  const eventHandler = (data) => {

    // Send messages verbatim
    if (data.type == "message") {
      res.write(`event: message\ndata: ${data.message}<br />\n\n`);
      return;
    }
    // Debug messages get special formatting
    if (data.type == "debug-message") {
      res.write(`event: message\ndata: <div style="text-indent: -1rem; padding-left: 1rem;">&gt; ${data.message}: ${escapeHtml(JSON.stringify(data.data))}</div>\n\n`);
    }

    // Webhooks mean that ACA-Py sent us data regarding presentations or credential issuance
    if (data.type == "webhook") {

      // Log it for debugging
      logger.trace(JSON.stringify(data, null, 2));
      res.write(`event: message\ndata: <div style="text-indent: -1rem; padding-left: 1rem;">&gt; Webhook data: ${escapeHtml(JSON.stringify(data.data))}</div>\n\n`);

      // Grab the state
      state = data?.data?.state;

      // Handle OID4VP webhooks
      if (data.path == "/webhook/topic/oid4vp/") {
        if (state == "request-retrieved")
          res.write(`event: status\ndata: <div style="text-align: center;">QRCode Scanned, awaiting presentation...</div>\n\n`);
        if (state == "presentation-invalid")
          res.write(`event: status\ndata: <div style="text-align: center;">Presentaion verification failed</div>\n\n`);
        if (state == "presentation-valid")
          res.write(`event: status\ndata: <div style="text-align: center;">Presentation Verified!</div>\n\n`);
      }

      // Handle OID4VCI webhooks
      if (data.path == "/webhook/topic/oid4vci/") {
        if (state == "issued") {
          res.write(`event: qrcode\ndata: Credential Issued!\n\n`);
          return;
        }
      }
    }
    res.write(`event: debug\ndata: ${escapeHtml(JSON.stringify(data))}\n\n`);

    // For OID4VCI: when we receive a "qrcode" message, generate a code and send it to the browser
    if ("qrcode" in data) {
      var qrcode = new QRCode({
        content: data.qrcode,
        padding: 4,
        width: 256,
        height: 256,
        color: "#000000",
        background: "#ffffff",
        ecl: "M",
      });
      logger.debug(data.qrcode);
      res.write(`event: qrcode\ndata: ${qrcode.svg().replace(/\r?\n|\r/g, " ")}\n\n`);
    }
  };

  events.on(`${event_type}-${req.params.id}`, eventHandler);

  res.on("close", () => {
    events.off(`${event_type}-${req.params.id}`, eventHandler);
    res.end();
  });
}


// ########   #######  ##     ## ######## ########  ######
// ##     ## ##     ## ##     ##    ##    ##       ##    ##
// ##     ## ##     ## ##     ##    ##    ##       ##
// ########  ##     ## ##     ##    ##    ######    ######
// ##   ##   ##     ## ##     ##    ##    ##             ##
// ##    ##  ##     ## ##     ##    ##    ##       ##    ##
// ##     ##  #######   #######     ##    ########  ######
// Express.js Routes

// Render main app
app.get("/", (req, res) => {
  res.render("index", {"registrationId": uuidv4()});
});

// TEST-ONLY demo IACA root: the trust anchor for the demo's mDL, SD-JWT (x5c) and
// OID4VP verifier certificates. Wallets import it to trust the demo as issuer and verifier.
app.get("/iaca.pem", (req, res) => {
  res.attachment("acapy-oid4vc-demo-iaca.pem");
  res.send(iaca_certificate_pem);
});

// Credential Info route
app.get("/credential-info", async (req, res, next) => {
  try {
    const recordsUrl = `${API_BASE_URL}/oid4vci/exchange/records`;
    const commonHeaders = {
      accept: "application/json",
      "Content-Type": "application/json",
      "Authorization": "Bearer " + token.token,
    };
    if (API_KEY) {
      commonHeaders["X-API-KEY"] = API_KEY;
    }

    const response = await fetch(recordsUrl, {
      method: "GET",
      headers: commonHeaders
    });
    
    if (response.ok) {
      const records = await response.json();
      res.render("credential-info", { "page": "credential-info", records: JSON.stringify(records, null, 2) });
    } else {
      const respData = await response.text();
      res.status(response.status).send(`<div class="w3-panel w3-pale-red w3-border"><p>Failed to fetch records: ${respData}</p></div>`);
    }
  } catch (err) {
    next(err);
  }
});

// Update Status routes
app.get("/update-status", (req, res) => {
  res.render("update-status-form", {"page": "update-status"});
});
app.get("/update-status/select", (req, res) => {
  res.render(`update-status-fields`, {"page": "update-status"});
});
app.post("/update-status", async (req, res, next) => {
  try {
    const credType = req.body["credential-type"];
    const credId = req.body["credential-id"];
    
    let defId = "";
    if (credType === "jwt") {
      defId = jwtStatusListID;
    } else if (Object.hasOwn(sdJwtVariants, credType)) {
      defId = sdJwtVariants[credType].statusListID;
    } else {
      return res.status(400).send("Invalid credential type for status update.");
    }
    
    if (!defId) {
      return res.status(400).send("Status list for this credential type has not been created yet.");
    }

    const updateUrl = `${API_BASE_URL}/status-list/defs/${defId}/creds/${credId}`;
    const commonHeaders = {
      accept: "application/json",
      "Content-Type": "application/json",
      "Authorization": "Bearer " + token.token,
    };
    if (API_KEY) {
      commonHeaders["X-API-KEY"] = API_KEY;
    }

    const response = await fetch(updateUrl, {
      method: "PATCH",
      headers: commonHeaders,
      body: JSON.stringify({ status: "1" })
    });
    
    const respData = await response.text();
    
    if (respData.includes("StatusListCred record not found")) {
      res.send(`<div class="w3-panel w3-pale-red w3-border"><p>${respData}</p></div>`);
    } else if (response.ok) {
      res.send(`<div class="w3-panel w3-pale-green w3-border"><p>Status successfully updated for Credential Exchange ID: ${credId}</p></div>`);
    } else {
      res.status(response.status).send(`<div class="w3-panel w3-pale-red w3-border"><p>Failed to update status: ${respData}</p></div>`);
    }
  } catch (err) {
    next(err);
  }
});

// Render Credential Issuance form
app.get("/issue", (req, res) => {
  res.render("issue-form", {"page": "register", "registrationId": uuidv4()});
});
app.get("/issue/select", (req, res) => {
  console.log(req.query);
  const credType = req.query["credential-type"];
  const sdJwtVariant = Object.hasOwn(sdJwtVariants, credType) ? sdJwtVariants[credType] : undefined;
  res.render(`issue/${sdJwtVariant ? "sdjwt" : credType}`, {"page": "register", "registrationId": uuidv4(), "lastRefreshId": sdJwtVariant?.lastRefreshId ?? ""});
});

app.post("/issue", (req, res, next) => {
  // Begin Credential issuance flow
  //events.on(`${event_type}-${req.params.id}`, (data) => {
    console.log(req.body);
    switch(req.body["credential-type"]) {
      case "jwt":
        issue_jwt_credential(req, res).catch(next);
        break;
      case "sdjwt":
      case "sdjwt-multikey":
        issue_sdjwt_credential(req, res).catch(next);
        break;
      case "mdoc":
        issue_mdoc_credential(req, res).catch(next);
      break;
      default:
        res.status(400).send("");
    }
  });

  // Event Stream for Issuance page
  app.get("/stream/issue/:id", (req, res) => {
    handleEvents("issuance", req, res);
  });

  app.get("/present/select/:id", (req, res) => {
    console.log(req.query);
    res.render(`present/${req.query["credential-type"]}`, {"page": "register", "presentationId": req.params.id});
  });

  // Render Presentation Exchange form
  app.get("/present", (req, res) => {
    res.render("presentation", {"page": "present", "presentationId": uuidv4()});
  });

  app.get("/present/create/:id", (req, res, next) => {
    // Begin Presentation Exchange flow

    switch(req.query["credential-type"]) {
      case "jwt":
        create_jwt_vc_presentation(req, res).catch(next);
        break;
      case "multi":
        create_jwt_vc_presentation_multi(req, res).catch(next);
        break;
      case "sdjwt":
        create_sd_jwt_presentation(req, res).catch(next);
        break;
      case "mdoc":
        create_mdoc_presentation(req, res).catch(next);
        break;
      default:
        res.status(400).send("");
    }
  });

  // Event Stream for Presentation page
  app.get("/stream/present/:id", (req, res) => {
    handleEvents("presentation", req, res);
  });

  // ##      ## ######## ########  ##     ##  #######   #######  ##    ##  ######
  // ##  ##  ## ##       ##     ## ##     ## ##     ## ##     ## ##   ##  ##    ##
  // ##  ##  ## ##       ##     ## ##     ## ##     ## ##     ## ##  ##   ##
  // ##  ##  ## ######   ########  ######### ##     ## ##     ## #####     ######
  // ##  ##  ## ##       ##     ## ##     ## ##     ## ##     ## ##  ##         ##
  // ##  ##  ## ##       ##     ## ##     ## ##     ## ##     ## ##   ##  ##    ##
  //  ###  ###  ######## ########  ##     ##  #######   #######  ##    ##  ######
  // ACA-Py sends webhook events when something happens within ACA-Py (such as
    // when a credential is issued or a presentation has been varified). These
  // webhooks showcase the current state of ACA-Py flows and can be acted upon to
  // give users up-to-date and realtime info.

    app.post("/webhook/*topic", (req, res, next) => {
      logger.trace("Webhook received");
      logger.trace(req.path);
      logger.trace(JSON.stringify(req.body));
      if (req.path == "/webhook/topic/oid4vci/") {
        // If there's no exchange ID, we can't look up the request
        if (!req.body.exchange_id) { res.sendStatus(200); return; }

        // Check to see if this belongs to us
        let exchange = exchangeCache.get(req.body.exchange_id);
        if (!exchange) { res.sendStatus(200); return; }

        // Dispatch event
        events.emit(`issuance-${exchange.registrationId}`, {type: "webhook", path: req.path, data: req.body});
      }
      if (req.path == "/webhook/topic/oid4vp/") {
        // Look up by pres_def_id or dcql_query_id
        const lookupId = req.body.pres_def_id || req.body.dcql_query_id;
        if (!lookupId) { res.sendStatus(200); return; }

        // Check to see if this belongs to us
        let exchange = presentationCache.get(lookupId);
        if (!exchange) { res.sendStatus(200); return; }

        // Dispatch event
        events.emit(`presentation-${exchange.presentationId}`, {type: "webhook", path: req.path, data: req.body});
      }
      res.sendStatus(200);
    });

  app.listen(3000, () => {
    console.log("App listening on port 3000");
  });
