/******************************************************************************
 *
 *  Copyright 2014 Google, Inc.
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

#define LOG_TAG "bt_osi_semaphore"

#include "osi/semaphore.h"

#include <bluetooth/log.h>
#include <fcntl.h>
#include <malloc.h>
#include <poll.h>
#include <string.h>
#include <sys/eventfd.h>
#include <unistd.h>

#include "osi/include/allocator.h"
#include "osi/include/osi.h"

using namespace bluetooth;

struct semaphore_t {
  int fd;
};

semaphore_t* semaphore_new(unsigned int value) {
  semaphore_t* ret = static_cast<semaphore_t*>(osi_malloc(sizeof(semaphore_t)));
  ret->fd = eventfd(value, EFD_SEMAPHORE | EFD_NONBLOCK);
  if (ret->fd == INVALID_FD) {
    log::error("unable to allocate semaphore: {}", strerror(errno));
    osi_free(ret);
    ret = nullptr;
  }
  return ret;
}

void semaphore_free(semaphore_t* semaphore) {
  if (!semaphore) {
    return;
  }

  if (semaphore->fd != INVALID_FD) {
    close(semaphore->fd);
  }
  osi_free(semaphore);
}

void semaphore_wait(semaphore_t* semaphore) {
  log::assert_that(semaphore != nullptr, "assert failed: semaphore != NULL");
  log::assert_that(semaphore->fd != INVALID_FD, "assert failed: semaphore->fd != INVALID_FD");

  struct pollfd poll_fd = {
          .fd = semaphore->fd,
          .events = POLLIN,
          .revents = 0,
  };

  for (;;) {
    int ret = poll(&poll_fd, 1, -1);

    if (ret == -1) {
      // Call interrupted by a signal, try again.
      log::assert_that(errno == EINTR, "unexpected poll error: {}", strerror(errno));
      continue;
    }

    if ((poll_fd.revents & (POLLERR | POLLNVAL | POLLHUP)) != 0) {
      // The semaphore was destroyed.
      log::fatal("semaphore destroyed during a blocking wait");
    }

    if ((poll_fd.revents & POLLIN) == 0) {
      // Spurious response, try again.
      continue;
    }

    eventfd_t value;
    ret = eventfd_read(semaphore->fd, &value);

    if (ret == -1) {
      // Another spurious response, try again.
      log::assert_that(errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR,
                       "unexpected read error: {}", strerror(errno));
      continue;
    }

    // Semaphore successfully acquired.
    log::assert_that(value == 1, "unexpected read value {}", value);
    break;
  }
}

bool semaphore_try_wait(semaphore_t* semaphore) {
  log::assert_that(semaphore != nullptr, "assert failed: semaphore != NULL");
  log::assert_that(semaphore->fd != INVALID_FD, "assert failed: semaphore->fd != INVALID_FD");

  eventfd_t value;
  int ret = eventfd_read(semaphore->fd, &value);
  return ret != -1 && value == 1;
}

void semaphore_post(semaphore_t* semaphore) {
  log::assert_that(semaphore != nullptr, "assert failed: semaphore != NULL");
  log::assert_that(semaphore->fd != INVALID_FD, "assert failed: semaphore->fd != INVALID_FD");

  if (eventfd_write(semaphore->fd, 1ULL) == -1) {
    log::error("unable to post to semaphore: {}", strerror(errno));
  }
}

int semaphore_get_fd(const semaphore_t* semaphore) {
  log::assert_that(semaphore != nullptr, "assert failed: semaphore != NULL");
  log::assert_that(semaphore->fd != INVALID_FD, "assert failed: semaphore->fd != INVALID_FD");
  return semaphore->fd;
}
