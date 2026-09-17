/******************************************************************************
 *
 *  Copyright 2026 NXP
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 *
 ******************************************************************************/

#include <NxpHidReader.h>
#include <phNxpLog.h>
#include <phNxpNciHal_Adaptation.h>
#include <phNxpNciHal_ext.h>

std::unique_ptr<NxpHidReader> NxpHidReader::instance = nullptr;

NxpHidReader::NxpHidReader() {}

NxpHidReader::~NxpHidReader() {}

NxpHidReader *NxpHidReader::getInstance() {
  if (instance == nullptr) {
    instance = std::unique_ptr<NxpHidReader>(new NxpHidReader());
  }
  return instance.get();
}

bool NxpHidReader::isHidSubGidOid(uint8_t gid_oid) {
  if (gid_oid == HID_TRANS_SUB_GID_OID || gid_oid == HID_SET_POLL_SUB_GID_OID ||
      gid_oid == HID_GET_CONFIG_SUB_GID_OID ||
      gid_oid == HID_GET_POLL_SUB_GID_OID) {
    return true;
  }
  return false;
}

bool NxpHidReader::extnsRead(uint8_t *pData, uint16_t pLength) {
  if (!isHidPollSupported()) {
    return false;
  }
  if (checkInternalResponseAwaits(pData, pLength)) {
    /* consumed the respone with in HID module */
    return true;
  }
  if (checkResponseNtfHidTag(pData, pLength)) {
    std::vector<uint8_t> ntf = addVendorHeader(pData, pLength);
    if (!ntf.empty()) {
      phNxpNciHal_send_resp_ntf(ntf.data(), ntf.size());
    }
    return true;
  }
  return false;
}

void NxpHidReader::storeRfDiscoverMap(const uint8_t *pData, uint16_t dataLen) {
  if (pData[0] == 0x21 && pData[1] == 0x00) {
    if (isHidPollSupported()) {
      mDefultDiscovermap.clear();
      mDefultDiscovermap.insert(mDefultDiscovermap.end(), pData,
                                pData + dataLen);
    }
  }
}

bool NxpHidReader::extnsWrite(uint16_t dataLen, const uint8_t *pData) {
  /* if the command is RF discovery store
   * it in case of core generic handling required to enable discovery back */
  if (checkAndStoreRFDiscCmd(pData, dataLen)) {
    if (!isHidTechEnabled(pData, dataLen)) {
      sendDiscoverMapCmd(true);
    }
    if (updateDiscoveryAndSend(pData, dataLen)) {
      return true;
    } else {
      sendDiscoverMapCmd(false);
      return false;
    }
  }
  storeRfDiscoverMap(pData, dataLen);

  if (dataLen < 3 || pData == NULL || pData[0] != NCI_PROP_CMD_VAL ||
      pData[1] != NCI_READER_PROP_OID_VAL || !isHidSubGidOid(pData[3])) {
    return false;
  }
  switch (pData[3]) {
  case HID_GET_CONFIG_SUB_GID_OID:
    return handleGetHidSupported(dataLen, pData);
  case HID_SET_POLL_SUB_GID_OID:
    return handleEnableDisableHid(dataLen, pData);
  case HID_TRANS_SUB_GID_OID:
    return handleTransceive(dataLen, pData);
  case HID_GET_POLL_SUB_GID_OID:
    return handleGetHidPollMode(dataLen, pData);
  case HID_START_DEFAULT_DISC_GID_OID:
    return handleDeafultDiscovery(dataLen, pData);
  default:
    NXPLOG_NCIHAL_E("%s : Invalid Sub GID OID", __func__);
    break;
  }
  return true;
}

bool NxpHidReader::handleDeafultDiscovery(uint16_t dataLen,
                                          const uint8_t *pData) {
  if (getCurrentHidRFState() != HID_RF_CORE_GEN_ERROR) {
    sendResponse(HID_START_DEFAULT_DISC_GID_OID, RESPONSE_STATUS_FAILED, {});
    return true;
  }

  if (!sendRFDeactivateCmd(NCI_RF_DEACT_TYPE_IDLE)) {
    NXPLOG_NCIHAL_E("%s : Failed Deactivate to IDLE ", __func__);
    // TODO: Need to Abort in this case to sync MW & FW
  } else {
    if (!startDiscovery()) {
      NXPLOG_NCIHAL_E("%s : Failed to start discovery", __func__);
      // TODO: Need to Abort in this case to sync MW & FW
    }
  }
  sendResponse(HID_START_DEFAULT_DISC_GID_OID, RESPONSE_STATUS_OK, {});
  return true;
}

bool NxpHidReader::handleGetHidSupported(uint16_t dataLen,
                                         const uint8_t *pData) {
  if (pData == NULL || dataLen < 3) {
    return false;
  }
  std::vector<uint8_t> payload = {isHidPollSupported()};
  sendResponse(HID_GET_CONFIG_SUB_GID_OID, RESPONSE_STATUS_OK, payload);
  return true;
}

bool NxpHidReader::handleEnableDisableHid(uint16_t dataLen,
                                          const uint8_t *pData) {
  if (pData == NULL || dataLen < 3) {
    return false;
  }
  if (!isHidPollSupported()) {
    mHIDDiscoveryEnable = false;
    sendResponse(HID_SET_POLL_SUB_GID_OID, RESPONSE_STATUS_FAILED, {});
    return true;
  }
  if (pData[4] == HID_ENABLE) {
    mHIDDiscoveryEnable = true;
  } else {
    mHIDDiscoveryEnable = false;
    mResetDiscoverMap = true;
  }
  sendResponse(HID_SET_POLL_SUB_GID_OID, RESPONSE_STATUS_OK, {});
  return true;
}

bool NxpHidReader::handleGetHidPollMode(uint16_t dataLen,
                                        const uint8_t *pData) {
  if (pData == NULL || dataLen < 3) {
    return false;
  }
  sendResponse(HID_GET_POLL_SUB_GID_OID, RESPONSE_STATUS_OK,
               {mHIDDiscoveryEnable});
  return true;
}

bool NxpHidReader::handleTransceive(uint16_t dataLen, const uint8_t *pData) {
  if (pData == NULL || dataLen < 5) {
    return false;
  }
  if (!isHidPollSupported()) {
    sendResponse(HID_TRANS_SUB_GID_OID, RESPONSE_STATUS_FAILED, {});
    return true;
  }
  HidTagState currentState = getCurrentHidRFState();
  if (currentState != HID_RF_POLL_ACT &&
      currentState != HID_RF_W4_HOST_SELECT) {
    NXPLOG_NCIHAL_E("%s : Invalid state for HID commands", __func__);
    sendResponse(HID_TRANS_SUB_GID_OID, RESPONSE_STATUS_FAILED, {});
    return true;
  }

  int offset = NCI_PAYLOAD_LEN_INDEX;
  uint16_t payload_len = pData[offset++];
  payload_len--; // for Sub GID_OID
  offset++;      // for sub GID_OID;
  const uint8_t *actual_data = pData + offset;
  if (actual_data[0] == HID_SELECT_COMMAND && mMutiTag) {
    if (payload_len < (SERIAL_NO_SIZE + 1)) {
      NXPLOG_NCIHAL_E("%s : Invalid Select command", __func__);
      return true;
    }
    const uint8_t *pSno = actual_data + 1;
    if (std::memcmp(mSelectedSerialNo.data(), pSno, SERIAL_NO_SIZE) != 0) {
      NXPLOG_NCIHAL_D("%s : re-connect with different serial number", __func__);
      if (!sendRFDeactivateCmd(NCI_RF_DEACT_TYPE_SLEEP)) {
        NXPLOG_NCIHAL_E("%s : Failed to send Deactivate to sleep", __func__);
        sendResponse(HID_TRANS_SUB_GID_OID, RESPONSE_STATUS_FAILED, {});
        return true;
      }
    }
    updateW4TransceiveResp(true);
    if (phNxpNciHal_write_internal(payload_len, actual_data) < 0) {
      NXPLOG_NCIHAL_E("%s : Failed to send Select command", __func__);
      sendResponse(HID_TRANS_SUB_GID_OID, RESPONSE_STATUS_FAILED, {});
      updateW4TransceiveResp(false);
    }
  } else if (currentState == HID_RF_POLL_ACT) {
    updateW4TransceiveResp(true);
    if (phNxpNciHal_write_internal(payload_len, actual_data) < 0) {
      updateW4TransceiveResp(false);
      NXPLOG_NCIHAL_E("%s : Failed to send HID command", __func__);
      sendResponse(HID_TRANS_SUB_GID_OID, RESPONSE_STATUS_FAILED, {});
    }
  } else {
    NXPLOG_NCIHAL_E("%s : Invalid state for HID commands", __func__);
    sendResponse(HID_TRANS_SUB_GID_OID, RESPONSE_STATUS_FAILED, {});
  }
  return true;
}

void NxpHidReader::sendResponse(uint8_t subGidOid, uint8_t status,
                                const std::vector<uint8_t> &payload) {
  std::vector<uint8_t> response;
  response.push_back(NCI_PROP_RSP_VAL);
  response.push_back(NCI_READER_PROP_OID_VAL);
  response.push_back(2 + payload.size());
  response.push_back(subGidOid);
  response.push_back(status);
  if (!payload.empty()) {
    response.insert(response.end(), payload.begin(), payload.end());
  }
  phNxpNciHal_send_resp_ntf(response.data(), response.size());
}

bool NxpHidReader::checkAndStoreRFDiscCmd(const uint8_t *pData,
                                          uint16_t dataLen) {
  if (pData == NULL || dataLen < 5) {
    return false;
  }

  if (pData[0] == 0x21 && pData[1] == 0x03) {
    if (isHidPollSupported()) {
      mRFDiscCmd.clear();
      mRFDiscCmd.insert(mRFDiscCmd.end(), pData, pData + dataLen);
    }
    return true;
  }
  return false;
}

bool NxpHidReader::updateDiscoveryAndSend(const uint8_t *disc_cmd,
                                          uint16_t dataLen) {
  if (!isHidPollSupported() || !mHIDDiscoveryEnable) {
    return false;
  }
  if (!isHidTechEnabled(disc_cmd, dataLen)) {
    return addHidTechAndSend(disc_cmd, dataLen);
  }
  return false;
}

bool NxpHidReader::addHidTechAndSend(const uint8_t *disc_cmd, uint8_t dataLen) {
  if ((disc_cmd == NULL) || (dataLen < 4) || disc_cmd[0] != 0x21 ||
      disc_cmd[1] != 0x03) {
    return false;
  }
  std::vector<uint8_t> hid_disc_cmd(disc_cmd, disc_cmd + dataLen);
  int offset = NCI_PAYLOAD_LEN_INDEX;
  /* update len */
  hid_disc_cmd[offset] = hid_disc_cmd[offset] + 2;
  offset++;
  /* update number of discovery param */
  hid_disc_cmd[offset] = hid_disc_cmd[offset] + 1;
  hid_disc_cmd.push_back(HID_TECH);
  hid_disc_cmd.push_back(HID_FREQ);
  if (phNxpNciHal_write_internal(hid_disc_cmd.size(), hid_disc_cmd.data()) <
      0) {
    NXPLOG_NCIHAL_E("%s : Failed to send rf discovery command with hid tag",
                    __func__);
    return false;
  }
  return true;
}

void NxpHidReader::sendDiscoverMapCmd(bool isHidRfMap) {
  std::vector<uint8_t> disc_map_cmd = {0x21, 0x00, 0x0A, 0x03, 0x04, 0x03, 0x02,
                                       0x04, 0x02, 0x02, 0x84, 0x01, 0x01};
  NXPLOG_NCIHAL_D("%s : sendDiscoverMapCmd", __func__);
  if (!isHidRfMap && isHidPollSupported() && !mHIDDiscoveryEnable) {
    if (mResetDiscoverMap) {
      disc_map_cmd = mDefultDiscovermap;
      mResetDiscoverMap = false;
    } else {
      return;
    }
  } else if (!isHidRfMap || !isHidPollSupported() || !mHIDDiscoveryEnable) {
    return;
  }
  updateW4Ntf(false);
  updateW4Resp(true);
  if (phNxpNciHal_write_internal(disc_map_cmd.size(), disc_map_cmd.data()) <
          0 ||
      !waitForResponse()) {
    NXPLOG_NCIHAL_E("%s : Failed to send deafult rf discovery map command",
                    __func__);
    updateW4Resp(false);
  }
}

bool NxpHidReader::isHidTechEnabled(const uint8_t *disc_cmd, uint16_t dataLen) {
  if ((disc_cmd == NULL) || (dataLen < 4) || disc_cmd[0] != 0x21 ||
      disc_cmd[1] != 0x03) {
    return false;
  }
  uint8_t numConfigs = disc_cmd[3];
  for (uint8_t i = 0; i < numConfigs; i++) {
    uint16_t offset = 4 + (i * 2);
    if ((offset + 1) >= dataLen) {
      break;
    }
    if (disc_cmd[offset] == HID_TECH) {
      return true;
    }
  }
  return false;
}

bool NxpHidReader::sendRFDeactivateCmd(uint8_t rf_state) {
  std::vector<uint8_t> cmd = {0x21, 0x06, 0x01, rf_state};
  updateW4Resp(true);
  updateW4Ntf(true);
  bool status = true;
  if (phNxpNciHal_write_internal(cmd.size(), cmd.data()) < 0 ||
      !waitForResponse() || mLastResp.size() != 4 ||
      mLastResp[3] != RESPONSE_STATUS_OK) {
    NXPLOG_NCIHAL_E("%s : failed to send rf deactivate command", __func__);
    updateW4Resp(false);
    updateW4Ntf(false);
    status = false;
  }
  return status;
}

bool NxpHidReader::waitForResponse() {
  std::unique_lock<std::mutex> lock(mHidReaderMutex);
  bool status = mRespNtfCv.wait_for(lock, std::chrono::seconds(2), [this] {
    return (!mWaiting4Ntf && !mWaiting4Resp);
  });
  if (!status) {
    NXPLOG_NCIHAL_E("%s : timeout", __func__);
  }
  return status;
}

bool NxpHidReader::NotifyResponseReceived(uint8_t *pData, uint16_t pLength) {
  if (!mWaiting4Resp || pLength < 4 || pData == NULL ||
      pData[0] != NCI_RF_RESP_GID) {
    return false;
  }
  if (pData[1] == NCI_RF_DEACT_OID) {
    mLastResp.clear();
    mLastResp.insert(mLastResp.end(), pData, pData + pLength);
    if (mLastResp.size() != 4 || mLastResp[3] != 0x00) {
      updateW4Ntf(false);
      NXPLOG_NCIHAL_E("%s : Deactivate command response failed", __func__);
    }
    NotifyWait(HID_RESPONSE);
  } else if (pData[1] == NCI_RF_DISC_RESP_OID) {
    if (pData[3] != RESPONSE_STATUS_OK) {
      NXPLOG_NCIHAL_E("%s : Failed to start Discovery", __func__);
      // TODO: Need to Abort in this case to sync MW & FW
    }
    setHidRFState(HID_RF_DEFAULT);
    mMutiTag = false;
    NotifyWait(HID_RESPONSE);
  } else if (pData[1] == NCI_RF_DISCOVER_MAP_OID) {
    updateW4Resp(false);
    NotifyWait(HID_RESPONSE);
  } else {
    NXPLOG_NCIHAL_D("%s : Not a Internal Response ", __func__);
    return false;
  }
  return true;
}

bool NxpHidReader::NotifyNotificationReceived(uint8_t *pData,
                                              uint16_t pLength) {
  if (!mWaiting4Ntf || pLength < 4 || pData == NULL ||
      pData[0] != NCI_RF_NTF_GID || pData[1] != NCI_RF_DEACT_OID) {
    return false;
  }
  if (pData[3] == NCI_RF_DEACT_TYPE_SLEEP) {
    setHidRFState(HID_RF_SLEEP);
    NotifyWait(HID_NOTIFICATION);
  } else if (pData[3] == NCI_RF_DEACT_TYPE_IDLE) {
    setHidRFState(HID_RF_IDLE);
    NotifyWait(HID_NOTIFICATION);
  } else {
    NXPLOG_NCIHAL_D("%s : Not a Internal Internal ", __func__);
    return false;
  }
  return true;
}

void NxpHidReader::updateW4Ntf(bool value) {
  std::lock_guard<std::mutex> lock(mHidReaderMutex);
  mWaiting4Ntf = value;
}

void NxpHidReader::updateW4Resp(bool value) {
  std::lock_guard<std::mutex> lock(mHidReaderMutex);
  mWaiting4Resp = value;
}

void NxpHidReader::updateW4TransceiveResp(bool value) {
  std::lock_guard<std::mutex> lock(mHidTransceiveMutex);
  mWaiting4TransceiveResp = value;
}

void NxpHidReader::NotifyWait(HidTagResponseType_t responseType) {
  if (responseType == HID_RESPONSE) {
    updateW4Resp(false);
  } else if (responseType == HID_NOTIFICATION) {
    updateW4Ntf(false);
  }
  mRespNtfCv.notify_one();
}

bool NxpHidReader::checkIsHidRFActNTF(uint8_t *p_ntf, uint16_t pLength) {
  if (p_ntf == NULL || pLength < 5) {
    return false;
  }
  if (p_ntf[0] == 0x61 && p_ntf[1] == 0x05 && p_ntf[4] == 0x01 &&
      p_ntf[5] == 0x84 && p_ntf[6] == 0x75) {
    if (pLength > (8 + SERIAL_NO_SIZE)) {
      uint8_t *pSno = p_ntf + RF_NTF_SERIAL_NO_INDEX;
      std::memcpy(mSelectedSerialNo.data(), pSno, SERIAL_NO_SIZE);
    }
    setHidRFState(HID_RF_POLL_ACT);
    return true;
  }
  return false;
}

bool NxpHidReader::checkIsHidRFDiscNTF(uint8_t *p_ntf, uint16_t pLength) {
  if (p_ntf == NULL || pLength < 5) {
    return false;
  }
  if (p_ntf[0] == 0x61 && p_ntf[1] == 0x03 && p_ntf[4] == 0x01 &&
      p_ntf[5] == 0x84 && p_ntf[6] == 0x75) {
    mMutiTag = true;
    setHidRFState(HID_RF_W4_HOST_SELECT);
    return true;
  }
  return false;
}

HidTagState_t NxpHidReader::getCurrentHidRFState() { return mHIDRFState; }

void NxpHidReader::setHidRFState(HidTagState_t state) { mHIDRFState = state; }

bool NxpHidReader::checkResponseNtfHidTag(uint8_t *pData, uint16_t pLength) {
  if (pData == NULL || pLength < 1) {
    return false;
  }
  uint8_t mt = pData[0] & 0xE0;
  /* Handle NCI response and Notification pkt */
  if (mt == 0x40 || mt == 0x60) {
    if (checkIsHidRFActNTF(pData, pLength)) {
      return true;
    } else if (checkIsHidRFDiscNTF(pData, pLength)) {
      return true;
    } else if (checkAndRecover(pData, pLength)) {
      return true;
    }
    return false;
  }
  /* considering all response for hid will come on rf only
   * on others or transceive has not gone through
   * NxpHidReader:: handleTransceive API do not append the
   * Vendor NCI header
   */
  if (pData[0] != HID_RF_CONN_ID || !mWaiting4TransceiveResp) {
    return false;
  }
  if (getCurrentHidRFState() == HID_RF_POLL_ACT) {
    updateW4TransceiveResp(false);
    return true;
  }
  if (mMutiTag && (getCurrentHidRFState() == HID_RF_W4_HOST_SELECT)) {
    updateW4TransceiveResp(false);
    return true;
  }
  return false;
}

/*
 *
 * API checks the RF deacivated
 */
bool NxpHidReader::checkAndRecover(uint8_t *pData, uint16_t pLength) {
  if (pData == NULL || pLength < 4) {
    return false;
  }
  if (getCurrentHidRFState() == HID_RF_DEFAULT) {
    return false;
  }
  if (pData[0] == NCI_RF_NTF_GID && pData[1] == NCI_RF_DEACT_OID) {
    /* RF deactivated received */
    setHidRFState(HID_RF_DEFAULT);
    mMutiTag = false;
    if (pData[4] == NCI_RF_DH_REQ_DEACT) {
      /* RF deactiavte requested by Android layer
         send tag deactivation to HID app also in vendor ntf format */
      std::vector<uint8_t> ntf = addVendorHeader(pData, pLength);
      if (!ntf.empty()) {
        phNxpNciHal_send_resp_ntf(ntf.data(), ntf.size());
      }
      return false;
    }
    /* inform rf deactivation only to hid app
       by sending only vendor specific notification */
  } else if (pData[0] == NCI_CORE_GEN_NTF_GID &&
             pData[1] == NCI_CORE_GEN_ERR_OID) {
    setHidRFState(HID_RF_CORE_GEN_ERROR);
    /* RF deactiavte requested by Android layer
send tag deactivation to HID app also in vendor ntf format */
    std::vector<uint8_t> ntf = addVendorHeader(pData, pLength);
    if (!ntf.empty()) {
      phNxpNciHal_send_resp_ntf(ntf.data(), ntf.size());
    }
  } else {
    return false;
  }
  return true;
}

bool NxpHidReader::startDiscovery() {
  if (mRFDiscCmd.empty()) {
    NXPLOG_NCIHAL_E("%s : RF command not yet stored", __func__);
    return false;
  }
  sendDiscoverMapCmd(false);
  bool status = true;
  updateW4Ntf(false);
  updateW4Resp(true);
  if (updateDiscoveryAndSend(mRFDiscCmd.data(), mRFDiscCmd.size())) {
    NXPLOG_NCIHAL_D("%s : updated discovery command with HID", __func__);
  } else if (phNxpNciHal_write_internal(mRFDiscCmd.size(), mRFDiscCmd.data()) >
             0) {
    NXPLOG_NCIHAL_D("%s : updated discovery command", __func__);
  } else {
    NXPLOG_NCIHAL_E("%s : Failed to send discovery command", __func__);
    status = false;
  }
  if (!status || !waitForResponse() || mLastResp.size() != 4 ||
      mLastResp[3] != 0) {
    NXPLOG_NCIHAL_E("%s : failed to send discovery command", __func__);
    updateW4Resp(false);
    status = false;
  }
  mLastResp.clear();
  return status;
}

bool NxpHidReader::checkInternalResponseAwaits(uint8_t *pData,
                                               uint16_t pLength) {
  if (pData == NULL || pLength < 4) {
    return false;
  }

  if (NotifyResponseReceived(pData, pLength) ||
      NotifyNotificationReceived(pData, pLength)) {
    return true;
  }
  return false;
}

std::vector<uint8_t> NxpHidReader::BuildRFVendorNotification(uint8_t *pData,
                                                             uint16_t pLength) {
  if (pData == NULL || pLength < 5) {
    /* In case of invalid ntf return older build ntf */
    return mLastRFNtf;
  }
  mLastRFNtf.clear();
  mLastRFNtf.push_back(NCI_PROP_NTF_VAL);
  mLastRFNtf.push_back(NCI_READER_PROP_OID_VAL);
  mLastRFNtf.push_back(pLength + 2);
  mLastRFNtf.push_back(HID_RF_NTF_SUB_GID_OID);
  mLastRFNtf.push_back(RESPONSE_STATUS_OK);
  mLastRFNtf.insert(mLastRFNtf.end(), pData, pData + pLength);
  return mLastRFNtf;
}

std::vector<uint8_t> NxpHidReader::BuildVendorResponse(uint8_t *pData,
                                                       uint16_t pLength) {
  std::vector<uint8_t> resp_ntf;
  if (pData == NULL || pLength < 2) {
    return resp_ntf;
  }
  resp_ntf.push_back(NCI_PROP_RSP_VAL);
  resp_ntf.push_back(NCI_READER_PROP_OID_VAL);
  resp_ntf.push_back(pLength + 2);
  resp_ntf.push_back(HID_TRANS_SUB_GID_OID);
  resp_ntf.push_back(RESPONSE_STATUS_OK);
  resp_ntf.insert(resp_ntf.end(), pData, pData + pLength);
  return resp_ntf;
}

std::vector<uint8_t>
NxpHidReader::BuildCoreGenErrorNotification(uint8_t *pData, uint16_t pLength) {
  std::vector<uint8_t> resp_ntf;
  if (pData == NULL || pLength < 2) {
    return resp_ntf;
  }
  resp_ntf.push_back(NCI_PROP_RSP_VAL);
  resp_ntf.push_back(NCI_READER_PROP_OID_VAL);
  resp_ntf.push_back(pLength + 2);
  resp_ntf.push_back(HID_CORE_GEN_SUB_GID_OID);
  resp_ntf.push_back(RESPONSE_STATUS_OK);
  resp_ntf.insert(resp_ntf.end(), pData, pData + pLength);
  return resp_ntf;
}

std::vector<uint8_t> NxpHidReader::addVendorHeader(uint8_t *pData,
                                                   uint8_t pLength) {
  std::vector<uint8_t> resp_ntf;
  if (pData == NULL || pLength < 2) {
    return resp_ntf;
  }
  uint8_t mt = pData[0] & 0xE0;
  if (pData[0] == NCI_RF_NTF_GID || pData[0] == NCI_CORE_GEN_NTF_GID) {
    return BuildRFVendorNotification(pData, pLength);
  } else if (pData[0] == NCI_CORE_GEN_NTF_GID &&
             pData[1] == NCI_CORE_GEN_ERR_OID) {
    return BuildCoreGenErrorNotification(pData, pLength);
  } else if (mt != 0x40 && mt != 0x60) {
    return BuildVendorResponse(pData, pLength);
  }
  return resp_ntf;
}

bool NxpHidReader::isHidPollSupported() {
  unsigned long retval = 0;
  if (!GetNxpNumValue(NAME_NXP_ENABLE_HID_POLL, &retval,
                      sizeof(unsigned long))) {
    NXPLOG_NCIHAL_E(
        "Reading of NXP_ENABLE_HID_POLL failed. Default retval = %lu", retval);
  }
  if (retval) {
    bHidPollEnabled = true;
  } else {
    bHidPollEnabled = false;
  }
  return bHidPollEnabled && (nfcFL.chipType >= pn7220);
}

void NxpHidReader::reset() {
  mLastRFNtf.clear();
  mRFDiscCmd.clear();
  mLastRFNtf.clear();
  mSelectedSerialNo.fill(0);
  mMutiTag = false;
  mHIDDiscoveryEnable = false;
  mHIDRFState = HID_RF_DEFAULT;
  unsigned long retval = 0;
  if (!GetNxpNumValue(NAME_NXP_ENABLE_HID_POLL, &retval,
                      sizeof(unsigned long))) {
    NXPLOG_NCIHAL_E(
        "Reading of NXP_ENABLE_HID_POLL failed. Default retval = %lu", retval);
  }
  if (retval) {
    bHidPollEnabled = true;
  } else {
    bHidPollEnabled = false;
  }
}
