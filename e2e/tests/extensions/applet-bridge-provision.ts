import { createPublicKey, sign, verify } from "node:crypto";
import { expect, type APIRequestContext } from "../../helpers/arkret-test";
import { colandBaseUrl, colandServiceId } from "../../helpers/env";
import { authHeaders, canonicalTimestamp, canonicalJson, projectDidToCoreId, typedId, wireErrCode } from "../../helpers/coland-api";
import { generateWebvhKey } from "../../helpers/webvh-api";
import { type SignedPackage, type RealmActorIdentity, managedActorId, canonicalHash, authoringRequestUnsigned } from "./applet-bridge-material";
import { appletProducerKeyRef, submitManagedActorCreation, signedAppletTransactionHeaders } from "./applet-bridge-delivery";


export async function provisionAppletBot(request: APIRequestContext,token:string,signed: SignedPackage,realmId:string,idempotencyKey:string,options:{exerciseAuthoringKats?:boolean; botOperation?: RealmActorIdentity}): Promise<Record<string,unknown>> {
    const configureUrl=`${colandBaseUrl()}/_arkret/self/applets/${encodeURIComponent(signed.applet_package.applet_id)}/configurations`;
    const previewBody={effective_scope:{kind:"realm",realm_id:realmId},service_id:signed.applet_package.service_id,request_id:typedId("request"),display_name:"Applet Bot"};
    const serviceHeaders=(body:Record<string,unknown>,targetUri:string,key:string)=>signedAppletTransactionHeaders({body,targetUri,sourceServiceId:signed.applet_package.service_id,destinationServiceId:colandServiceId(),idempotencyKey:key,keyId:appletProducerKeyRef(signed),signingKey:signed.service_signing_private_key});
    const authorBaseUrl = String(signed.applet_package.base_url ?? "").replace(
      /\/$/,
      "",
    );
    const botOperation = options.botOperation ?? signed.bot_actor_operation;
    if (!botOperation) throw new Error("Independent Bot provision requires its own identity material");
    const material = await request.post(`${authorBaseUrl}/inspect/bot-authoring-material`, {
      data: {applet_id:signed.applet_package.applet_id,effective_scope:previewBody.effective_scope,request_id:previewBody.request_id,
        material:{inception:{did:botOperation.did,scid:botOperation.scid,versionId:botOperation.versionId,entry:botOperation.entry,didDocument:botOperation.didDocument},control_seed_b64url:botOperation.control_seed_b64url,request_id:previewBody.request_id}},
    });
    expect(material.status(), await material.text()).toBe(200);
    const {display_name,...fields}=previewBody;
    const configureBody={command:"configure",intent:{...fields,selection:{kind:"new_bot",display_name}}};
    const configure=()=>request.post(configureUrl,{headers:{...authHeaders(token,"POST",configureUrl),
      "content-type":"application/json","Idempotency-Key":idempotencyKey+"-configure"},data:canonicalJson(configureBody)});
    const configured=await configure();
    expect(configured.status(),await configured.text()).toBe(200);
    const result=await configured.json();
    expect(result.request_id).toBe(previewBody.request_id);
    expect(result.admission_status).toBe("accepted");
    const original=await request.post(authorBaseUrl+"/inspect/configuration-original",{data:{
      request_id:previewBody.request_id,applet_id:signed.applet_package.applet_id}});
    expect(original.status(),await original.text()).toBe(200);
    const execution=await original.json();
    expect(execution.intent).toMatchObject(configureBody.intent);
    const authoringRequest=execution.authoring_request;
    expect(authoringRequest.basis.request_id).toBe(previewBody.request_id);
    if(options.exerciseAuthoringKats!==false){
      const replay=await configure();
      expect(replay.status(),await replay.text()).toBe(200);
      expect(await replay.json()).toEqual(result);
    }
    const authorRequestOptions = {
      headers: { "content-type": "application/json" },
      data: canonicalJson({ authoring_request: authoringRequest }),
    };
    if (options.exerciseAuthoringKats !== false) {
      try {
        const rotateStationTrust = await request.post(
          `${authorBaseUrl}/inspect/station-key-current`,
          { data: { rotated: true } },
        );
        expect(rotateStationTrust.status()).toBe(200);
        const staleButCryptographicallyValid = await request.post(
          `${authorBaseUrl}/inspect/verify-authoring-original`,
          authorRequestOptions,
        );
        const staleTrustBody = await staleButCryptographicallyValid.json();
        expect(staleButCryptographicallyValid.status(), JSON.stringify(staleTrustBody)).toBeGreaterThanOrEqual(400);
        expect(staleTrustBody.error, JSON.stringify(staleTrustBody)).toBe(
          "authoring_request_proof_invalid",
        );
      } finally {
        const restoreStationTrust = await request.post(
          `${authorBaseUrl}/inspect/station-key-current`,
          { data: { rotated: false } },
        );
        expect(restoreStationTrust.status()).toBe(200);
      }
      const wrongTarget = structuredClone(authoringRequest) as Record<
        string,
        unknown
      >;
      const alternatePrincipalKey = generateWebvhKey();
      const alternatePrincipalDid = "did:web:wrong-principal.example";
      (
        wrongTarget.basis as Record<string, unknown>
      ).target_station_id = projectDidToCoreId(alternatePrincipalDid);
      const wrongTargetProof = wrongTarget.proof as Record<string, unknown>;
      wrongTargetProof.verification_method = `${alternatePrincipalDid}#station-signing`;
      const context="ak.applet_managed_actor_authoring_request_proof.v1";
      const wrongTargetBinding=Buffer.from(context+"\n"+canonicalJson({
        context,payload_digest:canonicalHash(authoringRequestUnsigned(wrongTarget)),
        verification_method:wrongTargetProof.verification_method,created_at:wrongTargetProof.created_at,
        audience_id:wrongTargetProof.audience_id,
      }));
      const signature = sign(null,wrongTargetBinding,alternatePrincipalKey.privateKey);
      wrongTargetProof.signature=signature.toString("base64url");
      expect(verify(null,wrongTargetBinding,createPublicKey(alternatePrincipalKey.privateKey),signature)).toBe(true);
      const wrongTargetResponse = await request.post(
        `${authorBaseUrl}/inspect/verify-authoring-original`,
        {
          headers: { "content-type": "application/json" },
          data: canonicalJson({ authoring_request: wrongTarget }),
        },
      );
      expect(wrongTargetResponse.status()).toBe(400);
      expect((await wrongTargetResponse.json()).error).toBe(
        "authoring_request_coordinate_mismatch",
      );
      const nestedUnknown = structuredClone(authoringRequest) as Record<
        string,
        unknown
      >;
      const nestedUnknownBasis = nestedUnknown.basis as Record<string, unknown>;
      nestedUnknownBasis.legacy = true;
      const nestedUnknownResponse = await request.post(
        `${authorBaseUrl}/inspect/verify-authoring-original`,
        {
          headers: { "content-type": "application/json" },
          data: canonicalJson({ authoring_request: nestedUnknown }),
        },
      );
      expect(nestedUnknownResponse.status()).toBe(400);
      expect((await nestedUnknownResponse.json()).error).toBe(
        "authoring_request_coordinate_mismatch",
      );

      const invertedWindow = structuredClone(authoringRequest) as Record<
        string,
        unknown
      >;
      invertedWindow.issued_at = canonicalTimestamp(
        new Date(
          Date.parse(String(invertedWindow.expires_at)) + 1_000,
        ),
      );
      const invertedWindowResponse = await request.post(
        `${authorBaseUrl}/inspect/verify-authoring-original`,
        {
          headers: { "content-type": "application/json" },
          data: canonicalJson({ authoring_request: invertedWindow }),
        },
      );
      expect(invertedWindowResponse.status()).toBe(410);
      expect((await invertedWindowResponse.json()).error).toBe(
        "authoring_request_expired",
      );

      const untrustedStation = structuredClone(
        authoringRequest,
      ) as Record<string, unknown>;
      const proof = untrustedStation.proof as { signature: string };
      const forged = Buffer.from(proof.signature, "base64url");
      expect(forged.length).toBe(64);
      forged[0] ^= 1;
      proof.signature = forged.toString("base64url");
      const untrustedStationResponse = await request.post(
        `${authorBaseUrl}/inspect/verify-authoring-original`,
        {
          headers: { "content-type": "application/json" },
          data: canonicalJson({ authoring_request: untrustedStation }),
        },
      );
      expect(untrustedStationResponse.status()).toBe(400);
      expect((await untrustedStationResponse.json()).error).toBe(
        "authoring_request_proof_invalid",
      );
    }

    const exerciseAuthoringKats = options.exerciseAuthoringKats !== false;
    const authoredRequests = exerciseAuthoringKats
      ? await Promise.all([
          request.post(
            `${authorBaseUrl}/inspect/verify-authoring-original`,
            authorRequestOptions,
          ),
          request.post(
            `${authorBaseUrl}/inspect/verify-authoring-original`,
            authorRequestOptions,
          ),
        ])
      : [
          await request.post(
            `${authorBaseUrl}/inspect/verify-authoring-original`,
            authorRequestOptions,
          ),
        ];
    const authored = authoredRequests[0];
    const authoredText = await authored.text();
    if (!authored.ok()) {
      throw new Error(
        `Bot provision authoring returned ${authored.status()}: ${authoredText}`,
      );
    }
    const authorOutcome = JSON.parse(authoredText) as Record<string, unknown>;
    if (exerciseAuthoringKats) {
      const concurrentReplay = authoredRequests[1];
      expect(concurrentReplay.status()).toBe(200);
      expect(canonicalJson(await concurrentReplay.json())).toBe(
        canonicalJson(authorOutcome),
      );
      const reloaded = await request.post(
        `${authorBaseUrl}/inspect/authoring-reload`,
      );
      expect(reloaded.status()).toBe(200);
      const replayed = await request.post(
        `${authorBaseUrl}/inspect/verify-authoring-original`,
        {
          headers: { "content-type": "application/json" },
          data: canonicalJson({ authoring_request: authoringRequest }),
        },
      );
      expect(replayed.status()).toBe(200);
      expect(canonicalJson(await replayed.json())).toBe(
        canonicalJson(authorOutcome),
      );
    }
    const createEvent = authorOutcome.create_event as Record<string,unknown>;
    expect(Object.keys(authorOutcome)).toEqual(["create_event"]);
    expect(createEvent.kind).toBe("ak.realm.actor.create");
    expect(createEvent.scope_ref).toEqual({kind:"realm_control",realm_id:realmId});
    expect((createEvent.payload as Record<string,unknown>).actor_id).toEqual(managedActorId(botOperation,realmId));
    const commit = await submitManagedActorCreation(request,signed,createEvent,`${idempotencyKey}-bot-create`);
    const creationRef={event_id:createEvent.event_id,commit_id:commit.commit_id,stream_ref:commit.stream_ref,stream_position:commit.stream_position};
    if (exerciseAuthoringKats) {
      const replay = await submitManagedActorCreation(request,signed,createEvent,`${idempotencyKey}-bot-create`);
      expect(replay).toEqual(commit);
      // Retired aggregate carrier cannot be smuggled into current Event admission.
      const targetUri=`${colandBaseUrl()}/_arkret/self/events`;
      const obsolete={event:createEvent,managed_actor_bundle:{}};
      const rejected=await request.post(targetUri,{headers:serviceHeaders(obsolete,targetUri,`${idempotencyKey}-obsolete`),data:canonicalJson(obsolete)});
      expect(rejected.status(),await rejected.text()).toBe(422);
      expect(wireErrCode(await rejected.json())).toBe("schema_violation");
    }
    return {bot_actor_id:managedActorId(botOperation,realmId),creation_ref:creationRef,create_event:createEvent};
}
