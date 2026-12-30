package auth

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"

	"github.com/mythologyli/zju-connect/log"
)

type QueryDeviceResult struct {
	SelfID        string `json:"selfId"`
	DeviceTrusted bool   `json:"deviceTrusted"`
}

func (s *Session) QueryDevice() (*QueryDeviceResult, error) {
	log.Println("Perform GET /passport/v1/security/queryDevice")

	u := s.baseURL + "/passport/v1/security/queryDevice"
	params := WithSharedParams(url.Values{
		"status": {"trust"}, // can be "trust" or "untrust" but no need
	})
	req, err := http.NewRequest(http.MethodGet, u+"?"+params.Encode(), nil)
	if err != nil {
		return nil, err
	}
	data, err := s.requestDevice(req)
	if err != nil {
		return nil, err
	}
	var state struct {
		SelfID        string `json:"selfId"`
		DeviceTrusted *bool  `json:"deviceTrusted"`
	}
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, err
	}
	if state.SelfID == "" || state.DeviceTrusted == nil {
		return nil, fmt.Errorf("queryDevice response missing selfId or deviceTrusted")
	}
	return &QueryDeviceResult{SelfID: state.SelfID, DeviceTrusted: *state.DeviceTrusted}, nil
}

func (s *Session) TrustDevice(idList []string) error {
	return s.changeDeviceTrust("trustDevice", idList)
}

func (s *Session) UntrustDevice(idList []string) error {
	return s.changeDeviceTrust("untrustDevice", idList)
}

func (s *Session) changeDeviceTrust(action string, ids []string) error {
	log.Printf("Perform POST /passport/v1/security/%s", action)
	body, err := json.Marshal(map[string][]string{"idList": ids})
	if err != nil {
		return err
	}
	u := s.baseURL + "/passport/v1/security/" + action + "?" + WithSharedParams(nil).Encode()
	req, err := http.NewRequest(http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	_, err = s.requestDevice(req)
	return err
}

func (s *Session) requestDevice(req *http.Request) (json.RawMessage, error) {
	s.setAuthJSONHeaders(req)
	resp, err := s.request(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := readOKResponse(resp)
	if err != nil {
		return nil, err
	}
	var result struct {
		Code    *int            `json:"code"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, err
	}
	if result.Code == nil {
		return nil, fmt.Errorf("%s response missing code", req.URL.Path)
	}
	if *result.Code != 0 {
		return nil, fmt.Errorf("%s failed with code %d: %s", req.URL.Path, *result.Code, result.Message)
	}
	return result.Data, nil
}
