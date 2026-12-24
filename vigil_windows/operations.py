"""Authenticated analyst reads and administrator-only changes for the Windows console."""
from fastapi import Depends, HTTPException, Query, Response
from pydantic import BaseModel, ConfigDict, Field, SecretStr
from anyio.from_thread import run_sync

from . import investigations as cases, policies, intelligence, response, reports


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Review(Input):
    revision: int
    status: str
    note: str = Field(default="", max_length=1024)


class Draft(Input):
    source: str = Field(min_length=1,max_length=6000)
    sample: str = Field(default="",max_length=12000)


class Policy(Input):
    expected_mode: str | None = None
    enabled: bool
    response: str = "off"
    source: str | None = Field(default=None,max_length=6000)
    create: bool = False


class Lookup(Input):
    indicator: str = Field(min_length=1,max_length=253)
    provider: str | None = None


class Credentials(Input):
    value: SecretStr = Field(max_length=6000)


class Action(Input):
    alert_id: int = Field(gt=0,le=2**63-1)
    operation: str


class Mode(Input):
    mode: str


def register(app, store, user, admin, stream):
    def signal(topic):
        run_sync(stream.send, {"type":topic})

    @app.exception_handler(ValueError)
    async def invalid_operation(request, error):
        from fastapi.responses import JSONResponse
        return JSONResponse({"detail":str(error)[:300]},status_code=400)

    @app.get("/api/behavior")
    def behavior(actor=Depends(user)):
        return dict(stream.behavior.summary(),error=stream.behavior_error)

    @app.post("/api/behavior/reset")
    def reset_behavior(actor=Depends(admin)):
        stream.behavior.reset(actor["name"])
        signal("behavior")
        return stream.behavior.summary()

    @app.post("/api/behavior/{start}/review")
    def review_behavior(start:int,actor=Depends(admin)):
        stream.behavior.review(start,actor["name"])
        signal("behavior")
        return stream.behavior.summary()

    @app.get("/api/incidents")
    def incidents(status: str | None = None, before: int | None = Query(None,gt=0,le=2**63-1),
                  actor=Depends(user)):
        return cases.list_cases(store,status,before)

    @app.get("/api/incidents/{number}")
    def detail(number:int, actor=Depends(user)):
        store.log(actor["name"],"case.read",str(number))
        return cases.incident(store,number)

    @app.patch("/api/incidents/{number}")
    def review_case(number:int, body:Review, actor=Depends(admin)):
        cases.update_case(store,number,actor["name"],body.revision,body.status,body.note)
        signal("incident")
        return cases.incident(store,number)

    @app.get("/api/incidents/{number}/report/{kind}")
    def download(number:int, kind:str, actor=Depends(user)):
        data, mime = reports.render(cases.incident(store,number),kind)
        store.log(actor["name"],"case.export",f"{number}.{kind}")
        return Response(data,media_type=mime,headers={
            "Content-Disposition":f'attachment; filename="Vigil-incident-{number}.{kind}"'})

    @app.post("/api/rules/test")
    def test_rule(body:Draft, actor=Depends(admin)):
        data = policies.replay(store,body.source,body.sample)
        store.log(actor["name"],"rule.test",data["rule"]["rule_id"])
        return data

    @app.put("/api/rules/{key}")
    def save_rule(key:str, body:Policy, actor=Depends(admin)):
        result = policies.change(store,actor["name"],key,**body.model_dump())
        signal("policy")
        return result

    @app.get("/api/intel/settings")
    def providers(actor=Depends(admin)):
        return intelligence.settings(store)

    @app.put("/api/intel/settings/{provider}")
    def provider_settings(provider:str, body:Credentials, actor=Depends(admin)):
        intelligence.configure(store,actor["name"],provider,body.value.get_secret_value())
        return intelligence.settings(store)

    @app.get("/api/intel/recent")
    def recent(actor=Depends(user)):
        with store.connect() as db:
            return [dict(r) for r in db.execute(
                "SELECT * FROM observed_hashes ORDER BY ts DESC LIMIT 30")]

    @app.post("/api/intel")
    def lookup(body:Lookup, actor=Depends(user)):
        if body.provider and actor["role"]!="admin":
            store.log(actor["name"],"access.denied","external lookup")
            raise HTTPException(403,"Administrator access required for external queries.")
        return intelligence.inspect(store,actor["name"],body.indicator,body.provider)

    @app.post("/api/intel/scan")
    def scan(body:Lookup,actor=Depends(admin)):
        return intelligence.scan(store,actor["name"],body.indicator)

    @app.get("/api/responses")
    def actions(before:int | None = Query(None,gt=0,le=2**63-1),actor=Depends(user)):
        return response.board(store,before)

    @app.put("/api/responses/mode")
    def set_mode(body:Mode,actor=Depends(admin)):
        response.configure(store,actor["name"],body.mode)
        signal("response")
        return response.board(store)

    @app.post("/api/responses")
    def propose(body:Action,actor=Depends(admin)):
        number = response.request(store,actor["name"],body.alert_id,body.operation)
        signal("response")
        return {"id":number}

    @app.post("/api/responses/{number}/{decision}")
    def decide(number:int,decision:str,actor=Depends(admin)):
        response.review(store,actor["name"],number,decision)
        signal("response")
        return {"id":number}
