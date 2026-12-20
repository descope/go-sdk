package mgmt

import (
	"context"

	"github.com/descope/go-sdk/descope"
	"github.com/descope/go-sdk/descope/api"
	"github.com/descope/go-sdk/descope/internal/utils"
	"github.com/descope/go-sdk/descope/sdk"
)

type scimKey struct {
	managementBase
}

var _ sdk.SCIMKey = &scimKey{}

func (s *scimKey) Create(ctx context.Context, tenantID, ssoID, name, description string, expireTime int64, permittedIPs []string) (*descope.SCIMKeyCreateResponse, error) {
	if tenantID == "" {
		return nil, utils.NewInvalidArgumentError("tenantID")
	}
	body := makeSCIMKeyBody(tenantID, ssoID)
	body["name"] = name
	body["description"] = description
	body["expireTime"] = expireTime
	if permittedIPs != nil {
		body["permittedIps"] = permittedIPs
	}
	return s.create(ctx, api.Routes.ManagementSCIMKeyCreate(), body)
}

func (s *scimKey) Rotate(ctx context.Context, tenantID, ssoID, name, description string, expireTime int64, revokeMode descope.SCIMKeyRevokeMode, permittedIPs []string) (*descope.SCIMKeyCreateResponse, error) {
	if tenantID == "" {
		return nil, utils.NewInvalidArgumentError("tenantID")
	}
	body := makeSCIMKeyBody(tenantID, ssoID)
	body["name"] = name
	body["description"] = description
	body["expireTime"] = expireTime
	body["revokeMode"] = revokeMode
	if permittedIPs != nil {
		body["permittedIps"] = permittedIPs
	}
	return s.create(ctx, api.Routes.ManagementSCIMKeyRotate(), body)
}

func (s *scimKey) Update(ctx context.Context, tenantID, ssoID, keyID string, expireTime *int64, permittedIPs []string) (*descope.AccessKeyResponse, error) {
	if tenantID == "" {
		return nil, utils.NewInvalidArgumentError("tenantID")
	}
	if keyID == "" {
		return nil, utils.NewInvalidArgumentError("keyID")
	}
	body := makeSCIMKeyBody(tenantID, ssoID)
	body["keyId"] = keyID
	if expireTime != nil {
		body["expireTime"] = *expireTime
	}
	if permittedIPs != nil {
		body["permittedIps"] = permittedIPs
	}
	res, err := s.client.DoPostRequest(ctx, api.Routes.ManagementSCIMKeyUpdate(), body, nil, "")
	if err != nil {
		return nil, err
	}
	return unmarshalAccessKeyResponse(res)
}

func (s *scimKey) Revoke(ctx context.Context, tenantID, ssoID string, revokeMode descope.SCIMKeyRevokeMode) ([]string, error) {
	if tenantID == "" {
		return nil, utils.NewInvalidArgumentError("tenantID")
	}
	body := makeSCIMKeyBody(tenantID, ssoID)
	body["revokeMode"] = revokeMode
	res, err := s.client.DoPostRequest(ctx, api.Routes.ManagementSCIMKeyRevoke(), body, nil, "")
	if err != nil {
		return nil, err
	}
	resBody := struct {
		RevokedKeyIDs []string `json:"revokedKeyIds"`
	}{}
	if err := utils.Unmarshal([]byte(res.BodyStr), &resBody); err != nil {
		return nil, err
	}
	return resBody.RevokedKeyIDs, nil
}

func (s *scimKey) Activate(ctx context.Context, tenantID, ssoID string, keyIDs []string) ([]string, error) {
	if tenantID == "" {
		return nil, utils.NewInvalidArgumentError("tenantID")
	}
	if len(keyIDs) == 0 {
		return nil, utils.NewInvalidArgumentError("keyIDs")
	}
	body := makeSCIMKeyBody(tenantID, ssoID)
	body["keyIds"] = keyIDs
	res, err := s.client.DoPostRequest(ctx, api.Routes.ManagementSCIMKeyActivate(), body, nil, "")
	if err != nil {
		return nil, err
	}
	resBody := struct {
		ActivatedKeyIDs []string `json:"activatedKeyIds"`
	}{}
	if err := utils.Unmarshal([]byte(res.BodyStr), &resBody); err != nil {
		return nil, err
	}
	return resBody.ActivatedKeyIDs, nil
}

func (s *scimKey) Load(ctx context.Context, tenantID, ssoID string) ([]*descope.SCIMKeyResponse, error) {
	if tenantID == "" {
		return nil, utils.NewInvalidArgumentError("tenantID")
	}
	req := &api.HTTPRequest{
		QueryParams: map[string]string{"tenantId": tenantID},
	}
	if ssoID != "" {
		req.QueryParams["ssoId"] = ssoID
	}
	res, err := s.client.DoGetRequest(ctx, api.Routes.ManagementSCIMKeyLoad(), req, "")
	if err != nil {
		return nil, err
	}
	resBody := struct {
		Keys []*descope.SCIMKeyResponse `json:"keys"`
	}{}
	if err := utils.Unmarshal([]byte(res.BodyStr), &resBody); err != nil {
		return nil, err
	}
	return resBody.Keys, nil
}

func (s *scimKey) create(ctx context.Context, route string, body map[string]any) (*descope.SCIMKeyCreateResponse, error) {
	res, err := s.client.DoPostRequest(ctx, route, body, nil, "")
	if err != nil {
		return nil, err
	}
	resBody := &descope.SCIMKeyCreateResponse{}
	if err := utils.Unmarshal([]byte(res.BodyStr), resBody); err != nil {
		return nil, err
	}
	return resBody, nil
}

func makeSCIMKeyBody(tenantID, ssoID string) map[string]any {
	body := map[string]any{"tenantId": tenantID}
	if ssoID != "" {
		body["ssoId"] = ssoID
	}
	return body
}
