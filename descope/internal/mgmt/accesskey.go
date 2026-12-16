package mgmt

import (
	"context"

	"github.com/descope/go-sdk/descope"
	"github.com/descope/go-sdk/descope/api"
	"github.com/descope/go-sdk/descope/internal/utils"
	"github.com/descope/go-sdk/descope/sdk"
)

type accessKey struct {
	managementBase
}

var _ sdk.AccessKey = &accessKey{}

func (a *accessKey) Create(ctx context.Context, name string, description string, expireTime int64, roleNames []string, tenants []*descope.AssociatedTenant, userID string, customClaims map[string]any, permittedIPs []string, customAttributes map[string]any, resource *descope.AccessKeyResource) (string, *descope.AccessKeyResponse, error) {
	if name == "" {
		return "", nil, utils.NewInvalidArgumentError("name")
	}
	if resource != nil && resource.Remove {
		return "", nil, utils.NewInvalidArgumentError("resource.Remove")
	}
	if resource != nil && resource.ID == "" {
		return "", nil, utils.NewInvalidArgumentError("resource.ID")
	}
	if resource != nil && len(resource.Scopes) == 0 {
		return "", nil, utils.NewInvalidArgumentError("resource.Scopes")
	}
	body := makeCreateAccessKeyBody(name, expireTime, roleNames, tenants, userID, customClaims, description, permittedIPs, customAttributes, resource)
	res, err := a.client.DoPostRequest(ctx, api.Routes.ManagementAccessKeyCreate(), body, nil, "")
	if err != nil {
		return "", nil, err
	}
	return unmarshalCreatedAccessKeyResponse(res)
}

func (a *accessKey) Load(ctx context.Context, id string) (*descope.AccessKeyResponse, error) {
	if id == "" {
		return nil, utils.NewInvalidArgumentError("id")
	}
	req := &api.HTTPRequest{
		QueryParams: map[string]string{"id": id},
	}
	res, err := a.client.DoGetRequest(ctx, api.Routes.ManagementAccessKeyLoad(), req, "")
	if err != nil {
		return nil, err
	}
	return unmarshalAccessKeyResponse(res)
}

func (a *accessKey) SearchAll(ctx context.Context, request *descope.AccessKeysSearchOptions) ([]*descope.AccessKeyResponse, error) {
	res, err := a.client.DoPostRequest(ctx, api.Routes.ManagementAccessKeySearchAll(), request, nil, "")
	if err != nil {
		return nil, err
	}
	return unmarshalAccessKeySearchAllResponse(res)
}

func (a *accessKey) Update(ctx context.Context, id, name string, description *string, roles []string, tenants []*descope.AssociatedTenant, customClaims map[string]any, permittedIPs []string, customAttributes map[string]any, resource *descope.AccessKeyResource) (*descope.AccessKeyResponse, error) {
	if id == "" {
		return nil, utils.NewInvalidArgumentError("id")
	}
	if name == "" {
		return nil, utils.NewInvalidArgumentError("name")
	}
	if resource != nil && resource.Remove && (resource.ID != "" || resource.Scopes != nil) {
		return nil, utils.NewInvalidArgumentError("resource.Remove")
	}
	// The scopes are never carried over from the key, so setting or changing the resource always names them, and an
	// empty resource is a mistake rather than a removal
	if resource != nil && !resource.Remove && len(resource.Scopes) == 0 {
		return nil, utils.NewInvalidArgumentError("resource.Scopes")
	}
	body := map[string]any{"id": id, "name": name}
	if description != nil {
		body["description"] = *description
	}
	if roles != nil {
		body["roleNames"] = roles
	}
	if tenants != nil {
		body["keyTenants"] = makeAssociatedTenantList(tenants)
	}
	if customClaims != nil {
		body["customClaims"] = customClaims
	}
	if permittedIPs != nil {
		body["permittedIps"] = permittedIPs
	}
	if len(customAttributes) > 0 {
		body["customAttributes"] = customAttributes
	}
	if resource != nil {
		if resource.Remove {
			// an empty resource removes the key's resource
			body["resource"] = map[string]any{}
		} else {
			body["resource"] = makeAccessKeyResourceBody(resource)
		}
	}
	res, err := a.client.DoPostRequest(ctx, api.Routes.ManagementAccessKeyUpdate(), body, nil, "")
	if err != nil {
		return nil, err
	}
	return unmarshalAccessKeyResponse(res)
}

func (a *accessKey) Deactivate(ctx context.Context, id string) error {
	if id == "" {
		return utils.NewInvalidArgumentError("id")
	}
	body := map[string]any{"id": id}
	_, err := a.client.DoPostRequest(ctx, api.Routes.ManagementAccessKeyDeactivate(), body, nil, "")
	return err
}

func (a *accessKey) DeactivateBatch(ctx context.Context, ids []string) error {
	if len(ids) == 0 {
		return utils.NewInvalidArgumentError("ids")
	}
	body := map[string]any{"ids": ids}
	_, err := a.client.DoPostRequest(ctx, api.Routes.ManagementAccessKeyDeactivateBatch(), body, nil, "")
	return err
}

func (a *accessKey) Activate(ctx context.Context, id string) error {
	if id == "" {
		return utils.NewInvalidArgumentError("id")
	}
	body := map[string]any{"id": id}
	_, err := a.client.DoPostRequest(ctx, api.Routes.ManagementAccessKeyActivate(), body, nil, "")
	return err
}

func (a *accessKey) ActivateBatch(ctx context.Context, ids []string) error {
	if len(ids) == 0 {
		return utils.NewInvalidArgumentError("ids")
	}
	body := map[string]any{"ids": ids}
	_, err := a.client.DoPostRequest(ctx, api.Routes.ManagementAccessKeyActivateBatch(), body, nil, "")
	return err
}

func (a *accessKey) Delete(ctx context.Context, id string) error {
	if id == "" {
		return utils.NewInvalidArgumentError("id")
	}
	body := map[string]any{"id": id}
	_, err := a.client.DoPostRequest(ctx, api.Routes.ManagementAccessKeyDelete(), body, nil, "")
	return err
}

func (a *accessKey) DeleteBatch(ctx context.Context, ids []string) error {
	if len(ids) == 0 {
		return utils.NewInvalidArgumentError("ids")
	}
	body := map[string]any{"ids": ids}
	_, err := a.client.DoPostRequest(ctx, api.Routes.ManagementAccessKeyDeleteBatch(), body, nil, "")
	return err
}

func (a *accessKey) Rotate(ctx context.Context, id string) (string, *descope.AccessKeyResponse, error) {
	if id == "" {
		return "", nil, utils.NewInvalidArgumentError("id")
	}
	body := map[string]any{"id": id}
	res, err := a.client.DoPostRequest(ctx, api.Routes.ManagementAccessKeyRotate(), body, nil, "")
	if err != nil {
		return "", nil, err
	}
	return unmarshalCreatedAccessKeyResponse(res)
}

func makeCreateAccessKeyBody(name string, expireTime int64, roleNames []string, tenants []*descope.AssociatedTenant, userID string, customClaims map[string]any, description string, permittedIPs []string, customAttributes map[string]any, resource *descope.AccessKeyResource) map[string]any {
	body := map[string]any{
		"name":             name,
		"expireTime":       expireTime,
		"roleNames":        roleNames,
		"keyTenants":       makeAssociatedTenantList(tenants),
		"userId":           userID,
		"customClaims":     customClaims,
		"description":      description,
		"permittedIps":     permittedIPs,
		"customAttributes": customAttributes,
	}
	if resource != nil {
		body["resource"] = makeAccessKeyResourceBody(resource)
	}
	return body
}

// makeAccessKeyResourceBody builds the resource of a create or update request. Create and Update reject a resource
// without scopes before calling it, so the scopes are always sent; the ID is omitted on an update that keeps the
// key's current resource.
func makeAccessKeyResourceBody(resource *descope.AccessKeyResource) map[string]any {
	body := map[string]any{"scopes": resource.Scopes}
	if resource.ID != "" {
		body["id"] = resource.ID
	}
	return body
}

func unmarshalCreatedAccessKeyResponse(res *api.HTTPResponse) (string, *descope.AccessKeyResponse, error) {
	akres := struct {
		Cleartext string
		Key       *descope.AccessKeyResponse
	}{}
	err := utils.Unmarshal([]byte(res.BodyStr), &akres)
	if err != nil {
		return "", nil, err
	}
	return akres.Cleartext, akres.Key, err
}

func unmarshalAccessKeyResponse(res *api.HTTPResponse) (*descope.AccessKeyResponse, error) {
	akres := struct {
		Key *descope.AccessKeyResponse
	}{}
	err := utils.Unmarshal([]byte(res.BodyStr), &akres)
	if err != nil {
		return nil, err
	}
	return akres.Key, err
}

func unmarshalAccessKeySearchAllResponse(res *api.HTTPResponse) ([]*descope.AccessKeyResponse, error) {
	akres := struct {
		Keys []*descope.AccessKeyResponse
	}{}
	err := utils.Unmarshal([]byte(res.BodyStr), &akres)
	if err != nil {
		return nil, err
	}
	return akres.Keys, err
}
