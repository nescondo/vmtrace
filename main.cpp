#include <iostream>
#include <string>
#include <unistd.h>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <sys/errno.h>
#include <linux/ptrace.h>
#include <deque>
#include <algorithm>
#include <vector>
#include <utility>

// ensure -p options are spelled exactly
enum class Policy { NONE, FIFO, LRU, CLOCK, LFU };
bool parse_policy(const std::string &name, Policy &out) {
  if (name == "fifo") {
    out = Policy::FIFO;
    return true;
  }
  
  if (name == "lru") {
    out = Policy::LRU;
    return true;
  }
  
  if (name == "clock") {
    out = Policy::CLOCK;
    return true;
  }
  
  if (name == "lfu") {
    out = Policy::LFU;
    return true;
  }
  
  return false;
}

// FIFO page replacement: return true if page_num causes a page fault
bool fifo_page_fault(unsigned long long page_num, int max_pages, std::deque<unsigned long long> &frames) {
  // page in memory, no page fault
  if (std::find(frames.begin(), frames.end(), page_num) != frames.end()) {
    return false;
  }
  
  // page fault - evict oldest when when all allocated pages in use
  if ((int) frames.size() >= max_pages) {
    frames.pop_front();
  }
  frames.push_back(page_num);
  return true;
}

// LRU page replacement: return true if page_num causes a page fault
// same as FIFO, but evict first frame/page in memory (lru) AND set MRU when used
bool lru_page_fault(unsigned long long page_num, int max_pages, std::deque<unsigned long long> &frames) {
  auto it = std::find(frames.begin(), frames.end(), page_num);
  // page in memory, no page fault, move it to back (mru)
  if (it != frames.end()) {
    frames.erase(it);
    frames.push_back(page_num);
    return false;
  }
  
  // page fault - evict lru (front) when memory is full
  if ((int) frames.size() >= max_pages) {
    frames.pop_front();
  }
  frames.push_back(page_num);
  return true;
}

// LFU page replacement: return true if page_num causes a page fault
// frames holds (page, reference count) for each page in memory, oldest page first
bool lfu_page_fault(unsigned long long page_num, int max_pages, std::vector<std::pair<unsigned long long, unsigned long long>> &frames) {
  // page in memory, no page fault - just count the reference
  for (auto &f : frames) {
    if (f.first == page_num) {
      f.second++;
      return false;
    }
  }

  // page fault - evict the least frequently used page when all allocated pages in use
  // (min_element returns the first minimum, so ties go to the oldest page)
  if ((int) frames.size() >= max_pages) {
    auto victim = std::min_element(frames.begin(), frames.end(),
                                   [](const std::pair<unsigned long long, unsigned long long> &a,
                                      const std::pair<unsigned long long, unsigned long long> &b) {
                                     return a.second < b.second;
                                   });
    frames.erase(victim);
  }
  frames.push_back(std::make_pair(page_num, 1ULL));
  return true;
}

// clock (second chance) page replacement: return true if page_num causes a page fault
// frames holds (page, reference bit) for each page in memory, hand is the clock hand, aka next slot
bool clock_page_fault(unsigned long long page_num, int max_pages, std::vector<std::pair<unsigned long long, bool>> &frames, int &hand) {
  // page in memory, no page fault - set ref. bit
  for (auto &f : frames) {
    if (f.first == page_num) {
      f.second = true;
      return false;
    }
  }

  // page fault - free slot available, no eviction needed
  if ((int) frames.size() < max_pages) {
    frames.push_back(std::make_pair(page_num, true));
    hand = frames.size() % max_pages;
    return true;
  }

  // page fault - all allocated pages in use: advance the hand, gives page w/ ref. bit second chance
  while (frames[hand].second) {
    frames[hand].second = false;
    hand = (hand + 1) % max_pages;
  }
  // evict the page under the hand and put the new page in its slot
  frames[hand] = std::make_pair(page_num, true);
  hand = (hand + 1) % max_pages;
  return true;
}

int main(int argc, char* argv[]) {
    // options
    int max_pages = 10;
    bool verbose = false;
    bool quiet = false;
    int opt;
    Policy policy = Policy::NONE;
    // leading '+' stops option parsing for vmtrace
    while ((opt = getopt(argc, argv, "+p:n:vq")) != -1) {
        switch (opt) {
            case 'p':
                if (!parse_policy(optarg, policy)) {
                  std::cerr << "Unknown policy: " << optarg << std::endl;
                  return 1;
                }
                break;
            case 'n':
                try {
                  size_t sizeUsed;
                  max_pages = std::stoi(optarg, &sizeUsed);
                  if (sizeUsed != std::string(optarg).size()) {
                    // trailing chars.
                    throw std::invalid_argument("trailing characters");
                  }
                } catch (const std::exception &) {
                  // not a number
                  std::cerr << "Page allocation must be a number" << std::endl;
                  return 1;
                }
                if (max_pages < 1) {
                  std::cerr << "Page allocation must be at least 1" << std::endl;
                  return 1;
                }
                break;
            case 'v':
                verbose = true;
                break;
            case 'q':
                quiet = true;
                break;
            default:
                std::cerr << "Usage: " << argv[0] << " -p: fifo,lru,clock,lfu; -n: max page alloc.; -v: verbose; -q: quiet mode command" << std::endl;
                return 1;
        }
    }
    if (policy == Policy::NONE) {
        std::cerr << "Missing -p policy (fifo, lru, clock, lfu)" << std::endl;
        return 1;
    }
    if (optind >= argc) {
        std::cerr << "Missing command to trace" << std::endl;
        return 1;
    }
    pid_t ch_pid = fork();
    if (ch_pid == 0) {
        // Tell parent to trace this process
        ptrace(static_cast<__ptrace_request>(PTRACE_TRACEME), getpid(), nullptr, nullptr);
        raise(SIGSTOP); // stop myself so the parent can start tracing
        char **args = &argv[optind];
        execvp(args[0], args);
    } else {
        user_regs_struct regs;
        unsigned long long mref = 0; // num. memory references so far
        unsigned long long cur_page = 0;
        unsigned long long pgfault = 0; // num. page faults so far
        std::deque<unsigned long long> fifo_frames; // pages in memory (fifo)
        std::deque<unsigned long long> lru_frames; // pages in memory (lru)
        std::vector<std::pair<unsigned long long, unsigned long long>> lfu_frames; // pages in memory + reference counts (lfu)
        std::vector<std::pair<unsigned long long, bool>> clock_frames; // pages in memory + reference bits (clock)
        int clock_hand = 0; // next slot the clock hand examines
        // Wait for the child to stop before starting to trace its system calls
        wait(nullptr);
        perror("After first wait in parent");
        ptrace((__ptrace_request) PTRACE_SETOPTIONS, ch_pid, nullptr, PTRACE_O_TRACESYSGOOD);
        perror("After PTRACE_SETOPTIONS");
        // Start tracing at the (first) system call of the child process
        ptrace((__ptrace_request) PTRACE_SINGLESTEP, ch_pid, nullptr, nullptr);
        perror("After PTRACE_SYSCALL");
        while(true) {
            pid_t who = wait(nullptr);
            if (errno)
                perror("After parent wait in loop");
            if (who == -1 || errno) break;
            // Get information about the current system call
            // get the CPU registers of the child (rip = addr. of next instruction)
            ptrace((__ptrace_request) PTRACE_GETREGS, ch_pid, nullptr, &regs);
            if (errno)
                perror("After GET_SYSCALL_INFO");
            if (errno) break;
            // get virtual page # from instruction addr
            unsigned long long mem_addr = regs.rip;
            unsigned long long page_num = mem_addr >> PAGE_SHIFT;
            mref++;
            bool page_fault = false;
            switch (policy) {
                case Policy::FIFO:
                    page_fault = fifo_page_fault(page_num, max_pages, fifo_frames);
                    break;
                case Policy::LRU:
                    page_fault = lru_page_fault(page_num, max_pages, lru_frames);
                    break;
                case Policy::CLOCK:
                    page_fault = clock_page_fault(page_num, max_pages, clock_frames, clock_hand);
                    break;
                case Policy::LFU:
                    page_fault = lfu_page_fault(page_num, max_pages, lfu_frames);
                    break;
                default:
                    break;
            }
            if (page_fault) {
              pgfault++;
            }
            if (!quiet) {
                if (page_num != cur_page) {
                    std::printf("[%llu/%llu] At: %llx Page: %llx\n", mref, pgfault, mem_addr, page_num);
                    cur_page = page_num;
                }
                else if (verbose)
                    std::printf("[%llu/%llu] At: %llx\n", mref, pgfault, mem_addr);
            }
            else if (page_fault && quiet) {
              // quiet mode: only show page faults
              std::printf("Page Fault #%llu at %llx\n", pgfault, page_num);
            }
            // Continue tracing to the next system call of the child process
            ptrace((__ptrace_request) PTRACE_SINGLESTEP, ch_pid, nullptr, nullptr);
        }
        std::printf("Page Allocation: %d, RefCount: %llu, Page Faults: %llu (%.4f%%)\n", max_pages, mref, pgfault, mref ? 100.0 * pgfault / mref : 0.0);
        std::cout << "From Parent" << std::endl;
    }
    return 0;
}
