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
#pragma once

/*include files*/
#include <phNfcStatus.h>
#include <phNfcTypes.h>
#include <vector>

using namespace std;
#define NxpHidReaderInstance (NxpHidReader::getInstance())

constexpr uint8_t NCI_READER_PROP_OID_VAL = 0x73;
constexpr uint8_t NCI_PROP_CMD_VAL = 0x2F;
constexpr uint8_t NCI_PROP_RSP_VAL = 0x4F;
constexpr uint8_t NCI_PROP_NTF_VAL = 0x6F;
constexpr uint8_t NCI_PAYLOAD_LEN_INDEX = 2;
constexpr uint8_t NCI_CORE_GEN_NTF_GID = 0x60;
constexpr uint8_t NCI_CORE_GEN_ERR_OID = 0x07;

constexpr uint8_t NCI_RF_RESP_GID = 0x41;
constexpr uint8_t NCI_RF_NTF_GID = 0x61;
constexpr uint8_t NCI_RF_ACT_OID = 0x05;
constexpr uint8_t NCI_RF_DISC_RESP_OID = 0x03;
constexpr uint8_t NCI_RF_DISCOVER_MAP_OID = 0x00;
constexpr uint8_t NCI_RF_DEACT_OID = 0x06;
constexpr uint8_t NCI_RF_DEACT_TYPE_SLEEP = 0x01;
constexpr uint8_t NCI_RF_DEACT_TYPE_IDLE = 0x00;
constexpr uint8_t NCI_RF_DH_REQ_DEACT = 0x00;
constexpr uint8_t HID_TECH = 0x75;
constexpr uint8_t HID_FREQ = 0x01;
constexpr uint8_t HID_ENABLE = 0x01;
constexpr uint8_t HID_RF_CONN_ID = 0x00;

constexpr uint8_t HID_GET_CONFIG_SUB_GID_OID = 0x21;
constexpr uint8_t HID_SET_POLL_SUB_GID_OID = 0x22;
constexpr uint8_t HID_TRANS_SUB_GID_OID = 0x23;
constexpr uint8_t HID_RF_NTF_SUB_GID_OID = 0x24;
constexpr uint8_t HID_GET_POLL_SUB_GID_OID = 0x25;
constexpr uint8_t HID_CORE_GEN_SUB_GID_OID = 0x26;
constexpr uint8_t HID_START_DEFAULT_DISC_GID_OID = 0x27;

constexpr uint8_t RESPONSE_STATUS_OK = 0x00;
constexpr uint8_t RESPONSE_STATUS_FAILED = 0x03;
constexpr uint8_t RESPONSE_STATUS_OPERATION_NOT_SUPPORTED = 0x0B;

constexpr uint8_t HID_SELECT_COMMAND = 0x81;
constexpr uint8_t RF_NTF_SERIAL_NO_INDEX = 11;
constexpr uint8_t SERIAL_NO_SIZE = 8;

typedef enum HidTagState {
  HID_RF_DEFAULT =
      0x00, /* No card active state same as default libnfc-nci discovery */
  HID_RF_IDLE,
  HID_RF_SLEEP,
  HID_RF_POLL_ACT,
  HID_RF_W4_HOST_SELECT,
  HID_RF_CORE_GEN_ERROR,
} HidTagState_t;

typedef enum HidTagResponseType {
  HID_RESPONSE,
  HID_NOTIFICATION,
} HidTagResponseType_t;

class NxpHidReader {
private:
  HidTagState_t mHIDRFState = HID_RF_DEFAULT;
  std::mutex mHidReaderMutex;
  std::mutex mHidTransceiveMutex;
  std::condition_variable mRespNtfCv;
  std::vector<uint8_t> mLastRFNtf;
  std::vector<uint8_t> mRFDiscCmd;
  std::vector<uint8_t> mLastResp;
  std::vector<uint8_t> mDefultDiscovermap;
  std::array<uint8_t, SERIAL_NO_SIZE> mSelectedSerialNo;
  bool mMutiTag = false;
  bool mWaiting4Ntf = false;
  bool mWaiting4Resp = false;
  bool mWaiting4TransceiveResp = false;
  bool mHIDDiscoveryEnable = false;
  bool bHidPollEnabled = false;
  bool mResetDiscoverMap = false;
  bool mScreenOnUnlock = false;
  bool isHidPollSupported();
  void setHidRFState(HidTagState_t state);
  static std::unique_ptr<NxpHidReader> instance;
  NxpHidReader();
  ~NxpHidReader();
  friend struct std::default_delete<NxpHidReader>;
  bool isHidSubGidOid(uint8_t gid_oid);
  bool waitForResponse();
  bool NotifyResponseReceived(uint8_t *pData, uint16_t pLength);
  bool NotifyNotificationReceived(uint8_t *pData, uint16_t pLength);
  void NotifyWait(HidTagResponseType_t responseType);
  void updateW4Resp(bool value);
  void updateW4Ntf(bool value);
  void updateW4TransceiveResp(bool value);
  bool checkAndStoreRFDiscCmd(const uint8_t *pData, uint16_t dataLen);
  void checkScreenStateCmd(const uint8_t *pData, uint16_t dataLen);
  bool checkInternalResponseAwaits(uint8_t *pData, uint16_t pLength);
  bool sendRFDeactivateCmd(uint8_t rf_state);
  bool startDiscovery();
  std::vector<uint8_t> BuildRFVendorNotification(uint8_t *pData,
                                                 uint16_t pLength);
  bool handleDeafultDiscovery(uint16_t dataLen, const uint8_t *pData);
  bool checkIsHidRFDiscNTF(uint8_t *pData, uint16_t pLength);
  std::vector<uint8_t> BuildVendorResponse(uint8_t *pData, uint16_t pLength);
  std::vector<uint8_t> BuildCoreGenErrorNotification(uint8_t *pData,
                                                     uint16_t pLength);
  bool checkAndRecover(uint8_t *pData, uint16_t pLength);
  bool updateDiscoveryAndSend(const uint8_t *disc_cmd, uint16_t dataLen);
  void sendDiscoverMapCmd(bool isHidRfMap);
  void storeRfDiscoverMap(const uint8_t *pData, uint16_t dataLen);
  bool isHidTechEnabled(const uint8_t *disc_cmd, uint16_t dataLen);
  bool addHidTechAndSend(const uint8_t *disc_cmd, uint8_t dataLen);
  void sendResponse(uint8_t subGidOid, uint8_t status,
                    const std::vector<uint8_t> &payload);
  HidTagState_t getCurrentHidRFState();
  bool handleEnableDisableHid(uint16_t dataLen, const uint8_t *pData);
  bool handleGetHidPollMode(uint16_t dataLen, const uint8_t *pData);
  bool handleGetHidSupported(uint16_t dataLen, const uint8_t *pData);
  bool handleTransceive(uint16_t dataLen, const uint8_t *pData);
  bool checkResponseNtfHidTag(uint8_t *pData, uint16_t pLength);
  std::vector<uint8_t> addVendorHeader(uint8_t *pData, uint8_t pLength);

public:
  NxpHidReader(const NxpHidReader &) = delete; /* Deleted copy constructor */
  NxpHidReader &
  operator=(const NxpHidReader &) = delete; /* Deleted assignment operator */
  bool extnsWrite(uint16_t dataLen, const uint8_t *pData);
  bool extnsRead(uint8_t *pData, uint16_t pLength);
  static NxpHidReader *getInstance();
  void reset();

  /**
   * @brief Releases all the resources
   * @return None
   *
   */
  static inline void finalize() {
    if (instance != nullptr) {
      instance.reset();
    }
  }
};
