/******************************************************************************
 *
 *  Copyright 2003-2012 Broadcom Corporation
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at:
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

/******************************************************************************
 *
 *  This interface file contains the interface to the Audio Video Control
 *  Transport Protocol (AVCTP).
 *
 ******************************************************************************/
#ifndef AVCT_API_H
#define AVCT_API_H

#include <bluetooth/log.h>
#include <bluetooth/types/address.h>

#include <cstdint>
#include <string>

#include "include/macros.h"
#include "stack/include/bt_hdr.h"

/*****************************************************************************
 *  Constants
 ****************************************************************************/

// API function return value result codes
enum class AvctResult : uint16_t {
  kSuccess = 0,         // Function successful
  kNoResources = 1,     // Not enough resources
  kBadHandle = 2,       // Bad handle
  kProfileIdInUse = 3,  // Profile ID already in use
  kNotOpen = 4,         // Connection not open
  kFail = 5,            // General purpose failure
  kMsgTooBig = 6,       // Message too big
  kBadParam = 0x11,     // Bad parameter
};

inline std::string avct_result_text(const AvctResult& result) {
  switch (result) {
    case AvctResult::kSuccess:
      return "SUCCESS";
    case AvctResult::kNoResources:
      return "NO_RESOURCES";
    case AvctResult::kBadHandle:
      return "BAD_HANDLE";
    case AvctResult::kProfileIdInUse:
      return "PROFILE_ID_IN_USE";
    case AvctResult::kNotOpen:
      return "NOT_OPEN";
    case AvctResult::kFail:
      return "FAIL";
    case AvctResult::kMsgTooBig:
      return "MSG_TOO_BIG";
    case AvctResult::kBadParam:
      return "BAD_PARAM";
    default:
      break;
  }
  RETURN_UNKNOWN_TYPE_STRING(AvctResult, result);
}

namespace std {
template <>
struct formatter<AvctResult> : string_formatter<AvctResult, avct_result_text> {};
}  // namespace std

/* Protocol revision numbers */
#define AVCT_REV_1_0 0x0100
#define AVCT_REV_1_2 0x0102
#define AVCT_REV_1_3 0x0103
#define AVCT_REV_1_4 0x0104

/* the layer_specific settings */
#define AVCT_DATA_CTRL 0x0001    /* for the control channel */
#define AVCT_DATA_BROWSE 0x0002  /* for the browsing channel */
#define AVCT_DATA_PARTIAL 0x0100 /* Only have room for a partial message */

/* Per the AVRC spec, minimum MTU for the control channel */
#define AVCT_MIN_CONTROL_MTU 48
/* Per the AVRC spec, minimum MTU for the browsing channel */
#define AVCT_MIN_BROWSE_MTU 335

/* Message offset.  The number of bytes needed by the protocol stack for the
 * protocol headers of an AVCTP message packet.
 */
#define AVCT_MSG_OFFSET 15
#define AVCT_BROWSE_OFFSET 17 /* the default offset for browsing channel */

/* Connection role. */
typedef enum {
  AVCT_ROLE_INITIATOR = 0, /* Initiator connection */
  AVCT_ROLE_ACCEPTOR = 1,  /* Acceptor connection */
} tAVCT_ROLE;

inline std::string avct_role_text(const tAVCT_ROLE& role) {
  switch (role) {
    CASE_RETURN_TEXT(AVCT_ROLE_INITIATOR);
    CASE_RETURN_TEXT(AVCT_ROLE_ACCEPTOR);
  }
  RETURN_UNKNOWN_TYPE_STRING(tAVCT_ROLE, role);
}

/* Command/Response indicator. */
#define AVCT_CMD 0 /* Command message */
#define AVCT_RSP 2 /* Response message */
#define AVCT_REJ 3 /* Message rejected */

// Control callback events.
enum class tAVCT_EVENT : uint8_t {
  CONNECT_CFM = 0,         // Connection confirm
  CONNECT_IND = 1,         // Connection indication
  DISCONNECT_CFM = 2,      // Disconnect confirm
  DISCONNECT_IND = 3,      // Disconnect indication
  CONG_IND = 4,            // Congestion indication
  UNCONG_IND = 5,          // Uncongestion indication
  BROWSE_CONN_CFM = 6,     // Browse Connection confirm
  BROWSE_CONN_IND = 7,     // Browse Connection indication
  BROWSE_DISCONN_CFM = 8,  // Browse Disconnect confirm
  BROWSE_DISCONN_IND = 9,  // Browse Disconnect indication
  BROWSE_CONG_IND = 10,    // Congestion indication
  BROWSE_UNCONG_IND = 11,  // Uncongestion indication
};

/*****************************************************************************
 *  Type Definitions
 ****************************************************************************/

/* Control callback function. */
typedef void(tAVCT_CTRL_CBACK)(uint8_t handle, tAVCT_EVENT event, AvctResult result,
                               const RawAddress* peer_addr);

/* Message callback function */
/* p_pkt->layer_specific is AVCT_DATA_CTRL or AVCT_DATA_BROWSE */
typedef void(tAVCT_MSG_CBACK)(uint8_t handle, uint8_t label, uint8_t cr, BT_HDR* p_pkt);

// Configuration parameters used by AVCT_CreateConnection
typedef struct {
  tAVCT_CTRL_CBACK* p_ctrl_cback;        // Control callback
  tAVCT_MSG_CBACK* p_msg_control_cback;  // Control message callback
  tAVCT_MSG_CBACK* p_msg_browse_cback;   // Browse message callback
  uint16_t profile_id;                   // Profile ID
  tAVCT_ROLE role;                       // Initiator/acceptor role
  bool is_controller;                    // Request Controller role
  bool is_target;                        // Request Target role
  bool is_passive;                       // If conflict, allow the other side to succeed
} tAVCT_CC;

/*****************************************************************************
 *  External Function Declarations
 ****************************************************************************/

/*******************************************************************************
 *
 * Function         AVCT_Register
 *
 * Description      This is the system level registration function for the
 *                  AVCTP protocol.  This function initializes AVCTP and
 *                  prepares the protocol stack for its use.  This function
 *                  must be called once by the system or platform using AVCTP
 *                  before the other functions of the API an be used.
 *
 *
 * Returns          void
 *
 ******************************************************************************/
void AVCT_Register();

/*******************************************************************************
 *
 * Function         AVCT_Deregister
 *
 * Description      This function is called to deregister use AVCTP protocol.
 *                  It is called when AVCTP is no longer being used by any
 *                  application in the system.  Before this function can be
 *                  called, all connections must be removed with
 *                  AVCT_RemoveConnection().
 *
 *
 * Returns          void
 *
 ******************************************************************************/
void AVCT_Deregister(void);

/**
 * Create an AVCTP connection.
 *
 * There are two types of connections, initiator and acceptor, as determined by
 * the cc.role parameter. When this function is called to create an initiator
 * connection, an AVCTP connection to the peer device is initiated if one does
 * not already exist. If an acceptor connection is created, the connection waits
 * passively for an incoming AVCTP connection from a peer device.
 *
 * @param peer_addr Bluetooth address of the peer device.
 * @param cc Connection configuration parameters.
 * @param p_handle Pointer to store the allocated connection handle.
 * @return AvctResult::kSuccess if successful, otherwise error.
 */
AvctResult AVCT_CreateConnection(const RawAddress& peer_addr, const tAVCT_CC& cc,
                                 uint8_t* p_handle);

/**
 * Remove an AVCTP connection.
 *
 * This function is called when the application is no longer using a connection.
 * If this is the last connection to a peer, the L2CAP channel for AVCTP will be
 * closed.
 *
 * @param handle The connection handle to remove.
 * @return AvctResult::kSuccess if successful, otherwise error.
 */
AvctResult AVCT_RemoveConnection(uint8_t handle);

/*******************************************************************************
 *
 * Function         AVCT_CreateBrowse
 *
 * Description      Create an AVCTP connection.  There are two types of
 *                  connections, initiator and acceptor, as determined by
 *                  the p_cc->role parameter.  When this function is called to
 *                  create an initiator connection, an AVCTP connection to
 *                  the peer device is initiated if one does not already exist.
 *                  If an acceptor connection is created, the connection waits
 *                  passively for an incoming AVCTP connection from a peer
 *                  device.
 *
 *
 * Returns          AvctResult::kSuccess if successful, otherwise error.
 *
 ******************************************************************************/
AvctResult AVCT_CreateBrowse(uint8_t handle, tAVCT_ROLE role);

/*******************************************************************************
 *
 * Function         AVCT_RemoveBrowse
 *
 * Description      Remove an AVCTP connection.  This function is called when
 *                  the application is no longer using a connection.  If this
 *                  is the last connection to a peer the L2CAP channel for AVCTP
 *                  will be closed.
 *
 *
 * Returns          AvctResult::kSuccess if successful, otherwise error.
 *
 ******************************************************************************/
AvctResult AVCT_RemoveBrowse(uint8_t handle);

/*******************************************************************************
 *
 * Function         AVCT_GetBrowseMtu
 *
 * Description      Get the peer_mtu for the AVCTP Browse channel of the given
 *                  connection.
 *
 * Returns          the peer browsing channel MTU.
 *
 ******************************************************************************/
uint16_t AVCT_GetBrowseMtu(uint8_t handle);

/*******************************************************************************
 *
 * Function         AVCT_GetPeerMtu
 *
 * Description      Get the peer_mtu for the AVCTP channel of the given
 *                  connection.
 *
 * Returns          the peer MTU size.
 *
 ******************************************************************************/
uint16_t AVCT_GetPeerMtu(uint8_t handle);

/**
 * Send an AVCTP control message to a peer device.
 *
 * In calling AVCT_ControlMsgReq(), the application should keep track of the
 * congestion state of AVCTP as communicated with events
 * tAVCT_EVENT::CONG_IND and tAVCT_EVENT::UNCONG_IND on the control channel.
 * If the application calls AVCT_ControlMsgReq() when AVCTP is congested,
 * the message may be discarded.
 *
 * The application may make its first call to AVCT_ControlMsgReq() after it
 * receives a tAVCT_EVENT::CONNECT_CFM or tAVCT_EVENT::CONNECT_IND event
 * on the control channel.
 *
 * @param handle The connection handle.
 * @param label The transaction label.
 * @param cr Command/Response indicator (AVCT_CMD or AVCT_RSP).
 * @param p_buf Pointer to the buffer containing the control message.
 *
 * @return AvctResult::kSuccess if successful.
 *         AvctResult::kBadHandle if the handle is invalid.
 *         AvctResult::kNotOpen if the channel is not bound to a link.
 *         AvctResult::kNoResources if p_buf is null.
 */
AvctResult AVCT_ControlMsgReq(uint8_t handle, uint8_t label, uint8_t cr, BT_HDR* p_buf);

/**
 * Send an AVCTP browse message to a peer device.
 *
 * In calling AVCT_BrowseMsgReq(), the application should keep track of the
 * congestion state of AVCTP as communicated with events
 * tAVCT_EVENT::BROWSE_CONG_IND and tAVCT_EVENT::BROWSE_UNCONG_IND on the browsing channel.
 * If the application calls AVCT_BrowseMsgReq() when AVCTP is congested,
 * the message may be discarded.
 *
 * The application may make its first call to AVCT_BrowseMsgReq() after it
 * receives a tAVCT_EVENT::BROWSE_CONN_CFM or tAVCT_EVENT::BROWSE_CONN_IND
 * event on the browsing channel.
 *
 * @param handle The connection handle.
 * @param label The transaction label.
 * @param cr Command/Response indicator (AVCT_CMD or AVCT_RSP).
 * @param p_buf Pointer to the buffer containing the browse message.
 *
 * @return AvctResult::kSuccess if successful.
 *         AvctResult::kBadHandle if the handle is invalid or browse channel is not allocated.
 *         AvctResult::kNotOpen if the channel is not bound to a link.
 *         AvctResult::kNoResources if p_buf is null.
 */
AvctResult AVCT_BrowseMsgReq(uint8_t handle, uint8_t label, uint8_t cr, BT_HDR* p_buf);

/*******************************************************************************
**
** Function         AVCT_Dumpsys
**
** Description      This function provides dumpsys data during the dumpsys
**                  procedure.
**
** Parameters:      fd: Descriptor used to write the AVCT internals
**
** Returns          void
**
*******************************************************************************/
void AVCT_Dumpsys(int fd);

namespace std {
template <>
struct formatter<tAVCT_EVENT> : enum_formatter<tAVCT_EVENT> {};
}  // namespace std

#endif /* AVCT_API_H */
